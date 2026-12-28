package relay

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const bridgeKey = "shared-relay-test-key-0123456789ab"

// bridgeRelayOn serves s on a loopback port, with the socket and the bridge
// where a relay mounts them.
func bridgeRelayOn(t *testing.T, s *Server) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET "+connectPath, s)
	mux.HandleFunc("GET "+bridgePath, s.ServeBridge)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: wsTimeout}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func newToken(t *testing.T) []byte {
	t.Helper()
	token := make([]byte, 32)
	_, _ = rand.Read(token)
	return token
}

// bridged opens both ends of one bridge, the serving one on serve and the
// calling one on call.
func bridged(t *testing.T, serve, call *Client, token []byte) (served, calling net.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
	defer cancel()
	type end struct {
		c   net.Conn
		err error
	}
	got := make(chan end, 1)
	go func() {
		c, err := serve.Bridge(ctx, token, true)
		got <- end{c, err}
	}()
	calling, err := call.Bridge(ctx, token, false)
	if err != nil {
		t.Fatalf("calling end: %v", err)
	}
	e := <-got
	if e.err != nil {
		t.Fatalf("serving end: %v", e.err)
	}
	t.Cleanup(func() { _ = calling.Close(); _ = e.c.Close() })
	return e.c, calling
}

func twoMembers(t *testing.T, addr string) (alpha, bravo *Client) {
	t.Helper()
	alpha = startClient(t, addr, bridgeKey, alphaID, nil)
	bravo = startClient(t, addr, bridgeKey, bravoID, nil)
	// Connected turns true once the hello went out, which can be before the
	// relay joined the member to its key. The relay introduces the two to
	// each other only after it joined both.
	waitFor(t, "both members on the relay", func() bool {
		return len(alpha.Siblings()) == 1 && len(bravo.Siblings()) == 1
	})
	return alpha, bravo
}

func TestABridgeCarriesBytesBothWays(t *testing.T) {
	alpha, bravo := twoMembers(t, bridgeRelayOn(t, New()))
	served, calling := bridged(t, alpha, bravo, newToken(t))

	big := make([]byte, 3<<20)
	_, _ = rand.Read(big)
	go func() { _, _ = calling.Write(big) }()
	got := make([]byte, len(big))
	if _, err := io.ReadFull(served, got); err != nil {
		t.Fatalf("read on the serving end: %v", err)
	}
	if !bytes.Equal(got, big) {
		t.Fatal("the serving end read other bytes than the calling end wrote")
	}

	go func() { _, _ = served.Write([]byte("answer")) }()
	back := make([]byte, 6)
	if _, err := io.ReadFull(calling, back); err != nil || string(back) != "answer" {
		t.Fatalf("read on the calling end = %q, %v", back, err)
	}
}

func TestABridgeNeedsAMemberOnItsKey(t *testing.T) {
	addr := bridgeRelayOn(t, New())
	loner, err := NewClient(ClientOptions{
		URL: "http://" + addr, Key: bridgeKey, FrameKey: testFrameKey,
		Self: Announce{InstanceID: alphaID},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
	defer cancel()
	if c, err := loner.Bridge(ctx, newToken(t), false); err == nil {
		_ = c.Close()
		t.Fatal("a bridge opened on a key nobody is connected on")
	}
}

func TestABridgeMeetsOnlyItsOwnToken(t *testing.T) {
	s := New()
	s.bridgeWait = 300 * time.Millisecond
	alpha, bravo := twoMembers(t, bridgeRelayOn(t, s))
	ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
	defer cancel()
	go func() {
		if c, err := alpha.Bridge(ctx, newToken(t), true); err == nil {
			_ = c.Close()
		}
	}()
	if c, err := bravo.Bridge(ctx, newToken(t), false); err == nil {
		_ = c.Close()
		t.Fatal("two ends with different tokens were joined")
	}
}

func TestABridgeEndsAtTheDailyLimitOfItsKey(t *testing.T) {
	s := New()
	s.BridgeLimits = BridgeLimits{Daily: 1 << 20}
	alpha, bravo := twoMembers(t, bridgeRelayOn(t, s))
	served, calling := bridged(t, alpha, bravo, newToken(t))

	go func() { _, _ = calling.Write(make([]byte, 2<<20)) }()
	n, _ := io.Copy(io.Discard, served)
	if n > 1<<20 {
		t.Errorf("%d bytes crossed a bridge whose key may move %d a day", n, 1<<20)
	}
	ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
	defer cancel()
	if c, err := bravo.Bridge(ctx, newToken(t), false); err == nil {
		_ = c.Close()
		t.Error("a key past its daily limit opened another bridge")
	}
}

func TestAKeyTurnedAwayAtItsDailyLimitOpensNoBridgeForTheRestOfTheDay(t *testing.T) {
	s := New()
	// Room for a few pieces and part of the next, as a real day ends.
	s.BridgeLimits = BridgeLimits{Daily: 1<<20 + 1000}
	alpha, bravo := twoMembers(t, bridgeRelayOn(t, s))
	served, calling := bridged(t, alpha, bravo, newToken(t))
	go func() { _, _ = calling.Write(make([]byte, 2<<20)) }()
	_, _ = io.Copy(io.Discard, served)

	ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
	defer cancel()
	c, err := bravo.Bridge(ctx, newToken(t), false)
	if err == nil {
		_ = c.Close()
		t.Fatal("a key turned away at its daily limit opened another bridge with the rest of the day's room")
	}
	if !strings.Contains(err.Error(), errBridgeLimit.Error()) {
		t.Errorf("the next bridge failed with %v, want the relay to name its limit", err)
	}
}

func TestTheMonthlyLimitCoversEveryKey(t *testing.T) {
	s := New()
	s.BridgeLimits = BridgeLimits{Monthly: 1 << 20}
	addr := bridgeRelayOn(t, s)
	alpha, bravo := twoMembers(t, addr)
	served, calling := bridged(t, alpha, bravo, newToken(t))
	go func() { _, _ = calling.Write(make([]byte, 2<<20)) }()
	_, _ = io.Copy(io.Discard, served)

	otherKey := "another-relay-test-key-0123456789"
	other := startClient(t, addr, otherKey, charlieID, nil)
	waitFor(t, "the other key's member", func() bool { return s.members(otherKey) })
	ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
	defer cancel()
	if c, err := other.Bridge(ctx, newToken(t), false); err == nil {
		_ = c.Close()
		t.Error("another key opened a bridge after the month's bytes were used up")
	}
}

func TestABridgeKeepsToTheRateOfItsKey(t *testing.T) {
	s := New()
	s.BridgeLimits = BridgeLimits{Rate: 1 << 20}
	alpha, bravo := twoMembers(t, bridgeRelayOn(t, s))
	served, calling := bridged(t, alpha, bravo, newToken(t))

	start := time.Now()
	go func() { _, _ = calling.Write(make([]byte, 2<<20)) }()
	if _, err := io.ReadFull(served, make([]byte, 2<<20)); err != nil {
		t.Fatalf("read: %v", err)
	}
	if took := time.Since(start); took < 800*time.Millisecond {
		t.Errorf("2 MiB crossed in %s at 1 MiB/s", took)
	}
}

func TestNoLimitsLeaveABridgeUnbounded(t *testing.T) {
	alpha, bravo := twoMembers(t, bridgeRelayOn(t, New()))
	served, calling := bridged(t, alpha, bravo, newToken(t))
	go func() { _, _ = calling.Write(make([]byte, 8<<20)); _ = calling.Close() }()
	if n, _ := io.Copy(io.Discard, served); n != 8<<20 {
		t.Errorf("%d of %d bytes crossed a relay without limits", n, 8<<20)
	}
}

func TestAnIdleBridgeEnds(t *testing.T) {
	s := New()
	s.bridgeIdle = 200 * time.Millisecond
	alpha, bravo := twoMembers(t, bridgeRelayOn(t, s))
	served, _ := bridged(t, alpha, bravo, newToken(t))
	start := time.Now()
	_ = served.SetReadDeadline(start.Add(wsTimeout))
	if _, err := served.Read(make([]byte, 1)); err == nil {
		t.Fatal("read a byte nobody sent")
	}
	if took := time.Since(start); took > wsTimeout/2 {
		t.Errorf("an idle bridge stayed open for %s", took)
	}
}

func TestRevokeEndsTheBridgesOfAKeyNoLongerServed(t *testing.T) {
	s := New()
	var refused atomic.Bool
	s.Admit = func(string) bool { return !refused.Load() }
	alpha, bravo := twoMembers(t, bridgeRelayOn(t, s))
	served, calling := bridged(t, alpha, bravo, newToken(t))

	s.Revoke()
	go func() { _, _ = calling.Write([]byte("still")) }()
	got := make([]byte, 5)
	if _, err := io.ReadFull(served, got); err != nil {
		t.Fatalf("a Revoke that changed nothing ended the bridge: %v", err)
	}

	refused.Store(true)
	s.Revoke()
	for name, end := range map[string]net.Conn{"serving": served, "calling": calling} {
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			_, _ = end.Read(got)
		}()
		select {
		case <-closed:
		case <-time.After(wsTimeout):
			t.Errorf("the %s end stays open", name)
		}
	}
}
