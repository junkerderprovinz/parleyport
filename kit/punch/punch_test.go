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
