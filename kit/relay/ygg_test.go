package relay

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/ygg"
)

func yggRelayOn(t *testing.T, s *Server) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET "+connectPath, s)
	mux.HandleFunc("GET "+bridgePath, s.ServeBridge)
	mux.HandleFunc("GET "+yggPath, s.ServeYggdrasil)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: wsTimeout}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

func yggNode(t *testing.T) (*ygg.Node, ed25519.PrivateKey) {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	n, err := ygg.New(key)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n, key
}

// linkThrough links node to the relay's node for c's group and keeps the link
// up until the test ends.
func linkThrough(t *testing.T, c *Client, node *ygg.Node, key ed25519.PrivateKey) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
	defer cancel()
	conn, hub, err := c.Yggdrasil(ctx, key)
	if err != nil {
		t.Fatalf("link to the relay's node: %v", err)
	}
	go func() { _ = node.HandleConn(conn, hub) }()
}

// echoOver links alpha and bravo to the relay's node and returns a connection
// from bravo's node to an echo on alpha's.
func echoOver(t *testing.T, alpha, bravo *Client) (net.Conn, *ygg.Node) {
	t.Helper()
	nodeA, keyA := yggNode(t)
	nodeB, keyB := yggNode(t)
	linkThrough(t, alpha, nodeA, keyA)
	linkThrough(t, bravo, nodeB, keyB)
	l, err := nodeA.Listen(80)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = io.Copy(c, c)
	}()
	addr := net.JoinHostPort(nodeA.Address().String(), "80")
	deadline := time.Now().Add(20 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		c, err := nodeB.DialContext(ctx, "tcp", addr)
		cancel()
		if err == nil {
			t.Cleanup(func() { _ = c.Close() })
			return c, nodeB
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial alpha over the relay's node: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestMembersReachEachOtherOverTheRelaysNode(t *testing.T) {
	alpha, bravo := twoMembers(t, yggRelayOn(t, New()))
	c, _ := echoOver(t, alpha, bravo)
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
}

func TestALinkToTheRelaysNodeNeedsAMemberOnItsKey(t *testing.T) {
	addr := yggRelayOn(t, New())
	loner, err := NewClient(ClientOptions{
		URL: "http://" + addr, Key: bridgeKey, FrameKey: testFrameKey,
		Self: Announce{InstanceID: alphaID},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, key := yggNode(t)
	ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
	defer cancel()
	if c, _, err := loner.Yggdrasil(ctx, key); err == nil {
		_ = c.Close()
		t.Fatal("a link opened on a key nobody is connected on")
	}
}

func TestARelayWithoutNodesIsToldApartWithoutAFailedHandshake(t *testing.T) {
	s := New()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	addr := strings.TrimPrefix(srv.URL, "http://")
	alpha := startClient(t, addr, bridgeKey, alphaID, nil)
	waitFor(t, "alpha on the relay", alpha.Connected)
	_, key := yggNode(t)
	for range 8 {
		ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
		_, _, err := alpha.Yggdrasil(ctx, key)
		cancel()
		if !errors.Is(err, ErrNoYggdrasil) {
			t.Fatalf("a link to a relay without nodes: %v, want ErrNoYggdrasil", err)
		}
	}
	// The relay counts a failure once its side of the socket notices the close.
	time.Sleep(500 * time.Millisecond)
	s.limiter.mu.Lock()
	defer s.limiter.mu.Unlock()
	if a := s.limiter.addrs["127.0.0.1"]; a != nil && a.fails > 0 {
		t.Fatalf("asking for a link counted %d failed handshakes against the address", a.fails)
	}
}

func TestTheRelaysNodeGoesOnceItsLastLinkEnds(t *testing.T) {
	s := New()
	s.yggIdle = 100 * time.Millisecond
	alpha, _ := twoMembers(t, yggRelayOn(t, s))
	_, key := yggNode(t)
	ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
	defer cancel()
	conn, _, err := alpha.Yggdrasil(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, "a node for the key", func() bool { return s.yggHubs() == 1 })
	_ = conn.Close()
	waitFor(t, "the node gone", func() bool { return s.yggHubs() == 0 })
}

func TestCloseStopsEveryNode(t *testing.T) {
	s := New()
	alpha, _ := twoMembers(t, yggRelayOn(t, s))
	_, key := yggNode(t)
	ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
	defer cancel()
	conn, _, err := alpha.Yggdrasil(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	waitFor(t, "a node for the key", func() bool { return s.yggHubs() == 1 })
	s.Close()
	if n := s.yggHubs(); n != 0 {
		t.Fatalf("%d nodes outlived Close", n)
	}
}

func TestALinkEndsAtTheDailyLimitOfItsKey(t *testing.T) {
	s := New()
	s.BridgeLimits = BridgeLimits{Daily: 256 << 10}
	alpha, bravo := twoMembers(t, yggRelayOn(t, s))
	c, nodeB := echoOver(t, alpha, bravo)
	go func() { _, _ = c.Write(make([]byte, 4<<20)) }()
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	n, _ := io.Copy(io.Discard, io.LimitReader(c, 4<<20))
	if n == 4<<20 {
		t.Fatal("the link carried past the daily limit")
	}
	waitFor(t, "bravo's link closed", func() bool { return nodeB.Links() == 0 })
}
