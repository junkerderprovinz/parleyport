package punch

import (
	"context"
	"crypto/ed25519"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"
)

// hardPort is a port whose NAT showed the relay another port than its own,
// as a NAT does that maps each destination apart.
func hardPort(t *testing.T) (*Port, ed25519.PrivateKey) {
	t.Helper()
	p, k := newPort(t)
	p.mu.Lock()
	p.reflected = netip.AddrPortFrom(p.Addr().Addr(), p.Addr().Port()+1)
	p.mu.Unlock()
	return p, k
}

// probeFrom waits for a probe of a hard port at peer and returns where it
// came from.
func probeFrom(t *testing.T, peer net.PacketConn, main netip.AddrPort) netip.AddrPort {
	t.Helper()
	buf := make([]byte, 1500)
	for {
		_ = peer.SetReadDeadline(time.Now().Add(guessAfter + 2*time.Second))
		n, from, err := peer.ReadFrom(buf)
		if err != nil {
			t.Fatalf("no probe: %v", err)
		}
		addr := netip.MustParseAddrPort(from.String())
		if n == punchSize && buf[3] == punchPing && addr != main {
			return addr
		}
	}
}

func TestAHardPortTakesTheLinkOnTheProbeThePeerMeets(t *testing.T) {
	hard, kh := hardPort(t)
	easy, ke := newPort(t)
	scout := udp(t)
	at := netip.MustParseAddrPort(scout.LocalAddr().String())
	token := NewToken()
	ctx, cancel := context.WithTimeout(context.Background(), guessAfter+5*time.Second)
	defer cancel()
	got := make(chan result, 1)
	go func() {
		c, err := hard.Connect(ctx, token, pub(ke), []netip.AddrPort{at}, false)
		got <- result{c, err}
	}()
	probe := probeFrom(t, scout, hard.Addr())
	c, err := easy.Connect(ctx, token, pub(kh), []netip.AddrPort{probe}, true)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	r := <-got
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer func() { _ = r.c.Close() }()
	if r.c.LocalAddr().String() != probe.String() {
		t.Errorf("link on %v, want the probe %v", r.c.LocalAddr(), probe)
	}
}

func TestAHardDialerDialsFromTheProbeThePeerReached(t *testing.T) {
	hard, kh := hardPort(t)
	easy, ke := newPort(t)
	scout := udp(t)
	at := netip.MustParseAddrPort(scout.LocalAddr().String())
	token := NewToken()
	ctx, cancel := context.WithTimeout(context.Background(), guessAfter+5*time.Second)
	defer cancel()
	got := make(chan result, 1)
	go func() {
		c, err := hard.Connect(ctx, token, pub(ke), []netip.AddrPort{at}, true)
		got <- result{c, err}
	}()
	probe := probeFrom(t, scout, hard.Addr())
	c, err := easy.Connect(ctx, token, pub(kh), []netip.AddrPort{probe}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	r := <-got
	if r.err != nil {
		t.Fatal(r.err)
	}
	defer func() { _ = r.c.Close() }()
	if r.c.LocalAddr().String() != probe.String() {
		t.Errorf("link on %v, want the probe %v", r.c.LocalAddr(), probe)
	}
}

func TestRandomPortsAimAtThePeersPublicIPv4Addresses(t *testing.T) {
	public := netip.MustParseAddr("203.0.113.9")
	candidates := []netip.AddrPort{
		netip.MustParseAddrPort("10.0.0.1:4000"),
		netip.AddrPortFrom(public, 4000),
		netip.MustParseAddrPort("127.0.0.1:4000"),
		netip.MustParseAddrPort("[2001:db8::1]:4000"),
	}
	got := randomPorts(candidates, 50)
	if len(got) != 50 {
		t.Fatalf("%d ports, want 50", len(got))
	}
	for _, a := range got {
		if a.Addr() != public || a.Port() < 1024 {
			t.Fatalf("aimed at %v", a)
		}
	}
	if randomPorts(candidates[:1], 50) != nil {
		t.Error("random ports without a public address")
	}
}

// When the peer meets more than one probe of a hard dialer, both sides must
// end up on the same connection.
func TestAHardDialerMetOnTwoProbesKeepsOneLink(t *testing.T) {
	for range 3 {
		hard, kh := hardPort(t)
		easy, ke := newPort(t)
		scout := udp(t)
		at := netip.MustParseAddrPort(scout.LocalAddr().String())
		token := NewToken()
		ctx, cancel := context.WithTimeout(context.Background(), guessAfter+5*time.Second)
		got := make(chan result, 1)
		go func() {
			c, err := hard.Connect(ctx, token, pub(ke), []netip.AddrPort{at}, true)
			got <- result{c, err}
		}()
		first := probeFrom(t, scout, hard.Addr())
		second := first
		for second == first {
			second = probeFrom(t, scout, hard.Addr())
		}
		c, err := easy.Connect(ctx, token, pub(kh), []netip.AddrPort{first, second}, false)
		if err != nil {
			t.Fatal(err)
		}
		r := <-got
		if r.err != nil {
			t.Fatal(r.err)
		}
		go func() { _, _ = c.Write([]byte("x")) }()
		_ = r.c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.ReadFull(r.c, make([]byte, 1)); err != nil {
			t.Fatalf("the two sides hold different links: %v", err)
		}
		_ = c.Close()
		_ = r.c.Close()
		cancel()
	}
}
