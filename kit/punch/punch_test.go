package punch

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/ipv4"
)

func newPort(t *testing.T) (*Port, ed25519.PrivateKey) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	p, err := Listen(key, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p, key
}

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

type result struct {
	c   net.Conn
	err error
}

// meetOver runs both ends of one punch, a towards b, with the candidates each
// would send the other.
func meetOver(t *testing.T, a, b *Port, ka, kb ed25519.PrivateKey, toA, toB []netip.AddrPort, wait time.Duration) (net.Conn, net.Conn, error) {
	t.Helper()
	token := NewToken()
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	got := make(chan result, 1)
	go func() {
		c, err := b.Connect(ctx, token, pub(ka), toA, false)
		got <- result{c, err}
	}()
	ca, err := a.Connect(ctx, token, pub(kb), toB, true)
	rb := <-got
	if ca != nil {
		t.Cleanup(func() { _ = ca.Close() })
	}
	if rb.c != nil {
		t.Cleanup(func() { _ = rb.c.Close() })
	}
	return ca, rb.c, errors.Join(err, rb.err)
}

func TestTwoPortsMeetAndCarryBytesBothWays(t *testing.T) {
	a, ka := newPort(t)
	b, kb := newPort(t)
	dead := netip.MustParseAddrPort("127.0.0.1:9")
	ca, cb, err := meetOver(t, a, b, ka, kb, []netip.AddrPort{dead, a.Addr()}, []netip.AddrPort{dead, b.Addr()}, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	big := make([]byte, 4<<20)
	_, _ = rand.Read(big)
	go func() { _, _ = ca.Write(big) }()
	got := make([]byte, len(big))
	if _, err := io.ReadFull(cb, got); err != nil || !bytes.Equal(got, big) {
		t.Fatalf("read %v, equal %v", err, bytes.Equal(got, big))
	}
	go func() { _, _ = cb.Write([]byte("back")) }()
	back := make([]byte, 4)
	if _, err := io.ReadFull(ca, back); err != nil || string(back) != "back" {
		t.Fatalf("back = %q, %v", back, err)
	}
}

// A NAT that maps each destination apart shows the peer another port than
// the relay saw, so the dialing side may know no candidate that works and
// has to answer where the peer's pings come from.
func TestADialerWithoutAWorkingCandidateMeetsAPeerThatReachesIt(t *testing.T) {
	a, ka := newPort(t)
	b, kb := newPort(t)
	dead := netip.MustParseAddrPort("127.0.0.1:9")
	if _, _, err := meetOver(t, a, b, ka, kb, []netip.AddrPort{a.Addr()}, []netip.AddrPort{dead}, 5*time.Second); err != nil {
		t.Fatal(err)
	}
}

func TestAPortTurnsAwayAPeerWithAnotherKey(t *testing.T) {
	a, ka := newPort(t)
	b, _ := newPort(t)
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	if _, _, err := meetOver(t, a, b, ka, stranger, []netip.AddrPort{a.Addr()}, []netip.AddrPort{b.Addr()}, 3*time.Second); err == nil {
		t.Fatal("a punch met a port under a key other than the one named")
	}
}

func TestAPunchWithoutAWorkingCandidateGivesUp(t *testing.T) {
	a, ka := newPort(t)
	b, kb := newPort(t)
	dead := []netip.AddrPort{netip.MustParseAddrPort("127.0.0.1:9")}
	start := time.Now()
	if _, _, err := meetOver(t, a, b, ka, kb, dead, dead, 2*time.Second); err == nil {
		t.Fatal("a punch met over candidates that lead nowhere")
	}
	if took := time.Since(start); took > 4*time.Second {
		t.Errorf("gave up after %s", took)
	}
}

func TestOnePortTakesManyPunches(t *testing.T) {
	hub, kh := newPort(t)
	for range 3 {
		p, kp := newPort(t)
		if _, _, err := meetOver(t, p, hub, kp, kh, []netip.AddrPort{p.Addr()}, []netip.AddrPort{hub.Addr()}, 10*time.Second); err != nil {
			t.Fatal(err)
		}
	}
}

func TestTheCandidatesNameThePortAndItsReflection(t *testing.T) {
	server := udp(t)
	go func() { _ = ServeSTUN(server) }()
	p, _ := newPort(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	stun := netip.MustParseAddrPort(server.LocalAddr().String())
	got := p.Candidates(ctx, stun)
	found := false
	for _, c := range got {
		if c == p.Addr() {
			found = true
		}
	}
	if !found {
		t.Errorf("candidates %v miss the port's own address %s", got, p.Addr())
	}
}

// ttlReader opens a UDP socket that reports the TTL each packet arrived with.
// Reading the TTL needs a platform that hands it over, so the test skips
// where it cannot.
func ttlReader(t *testing.T) (*ipv4.PacketConn, netip.AddrPort) {
	t.Helper()
	c := udp(t)
	pc := ipv4.NewPacketConn(c)
	if err := pc.SetControlMessage(ipv4.FlagTTL, true); err != nil {
		t.Skipf("no TTL on received packets here: %v", err)
	}
	return pc, netip.MustParseAddrPort(c.LocalAddr().String())
}

func readPing(t *testing.T, pc *ipv4.PacketConn) (ttl int, from net.Addr) {
	t.Helper()
	buf := make([]byte, 1500)
	for {
		_ = pc.SetReadDeadline(time.Now().Add(3 * time.Second))
		n, cm, from, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		if n == punchSize && buf[3] == punchPing {
			if cm == nil {
				t.Skip("no TTL on received packets here")
			}
			return cm.TTL, from
		}
	}
}

func answer(t *testing.T, p *Port, token Token, peer netip.AddrPort) {
	t.Helper()
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	t.Cleanup(cancel)
	go func() { _, _ = p.Connect(ctx, token, pub(other), []netip.AddrPort{peer}, false) }()
}

// The answering side starts before the dialing side, which learns of the
// punch only through the relay. Its first pings must open its own NAT
// without reaching the dialer's, whose NAT would otherwise hold the port the
// dialer is about to send from.
func TestAnAnsweringPortPingsLowBeforeItHoldsOn(t *testing.T) {
	pc, at := ttlReader(t)
	p, _ := newPort(t)
	answer(t, p, NewToken(), at)
	if ttl, _ := readPing(t, pc); ttl != primeTTL {
		t.Fatalf("first ping with TTL %d, want %d", ttl, primeTTL)
	}
	start := time.Now()
	for time.Since(start) < answerHold+5*pingEvery {
		if ttl, _ := readPing(t, pc); ttl > primeTTL {
			if took := time.Since(start); took < answerHold-pingEvery {
				t.Fatalf("pinging in full after %s", took)
			}
			return
		}
	}
	t.Fatal("still pinging low after the hold")
}

func TestAnAnsweringPortPingsInFullOnceTheDialerReachedIt(t *testing.T) {
	pc, at := ttlReader(t)
	p, _ := newPort(t)
	token := NewToken()
	answer(t, p, token, at)
	_, from := readPing(t, pc)
	if _, err := pc.WriteTo(punchPacket(punchPing, token), nil, from); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	for time.Since(start) < answerHold/2 {
		if ttl, _ := readPing(t, pc); ttl > primeTTL {
			return
		}
	}
	t.Fatal("still pinging low after the dialer's ping came in")
}

func TestPingsKeepTheirPaceWhenThePeerPingsFast(t *testing.T) {
	peer := udp(t)
	at := netip.MustParseAddrPort(peer.LocalAddr().String())
	p, _ := newPort(t)
	token := NewToken()
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	go func() { _, _ = p.Connect(ctx, token, pub(other), []netip.AddrPort{at}, true) }()
	to := net.UDPAddrFromAddrPort(p.Addr())
	for range 50 {
		_, _ = peer.WriteTo(punchPacket(punchPing, token), to)
	}
	pings := 0
	buf := make([]byte, 1500)
	deadline := time.Now().Add(5 * pingEvery)
	for {
		_ = peer.SetReadDeadline(deadline)
		n, _, err := peer.ReadFrom(buf)
		if err != nil {
			break
		}
		if n == punchSize && buf[3] == punchPing {
			pings++
		}
	}
	if pings > 8 {
		t.Fatalf("%d pings in %s", pings, 5*pingEvery)
	}
}

// Two members on one host with the same port number name each other's
// loopback address, which is the port itself.
func TestAnAnsweringPortHoldsOnPastItsOwnAddress(t *testing.T) {
	pc, at := ttlReader(t)
	p, _ := newPort(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() { _, _ = p.Connect(ctx, NewToken(), pub(other), []netip.AddrPort{p.Addr(), at}, false) }()
	start := time.Now()
	for time.Since(start) < answerHold-2*pingEvery {
		if ttl, _ := readPing(t, pc); ttl > primeTTL {
			t.Fatalf("pinging in full after %s", time.Since(start))
		}
	}
}
