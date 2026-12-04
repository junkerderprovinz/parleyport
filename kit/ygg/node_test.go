package ygg

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

func newNode(t *testing.T) *Node {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	n, err := New(priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

// link joins a and b over a loopback TCP connection, as the relay or a punched
// path would.
func link(t *testing.T, a, b *Node) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	ca, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cb := <-accepted
	go func() { _ = a.HandleConn(ca, b.PublicKey()) }()
	go func() { _ = b.HandleConn(cb, a.PublicKey()) }()
}

func dialRetrying(t *testing.T, n *Node, addr string) net.Conn {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		c, err := n.DialContext(ctx, "tcp", addr)
		cancel()
		if err == nil {
			return c
		}
		if time.Now().After(deadline) {
			t.Fatal(err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestLinkedNodesReachEachOtherOverTCP(t *testing.T) {
	a, b := newNode(t), newNode(t)
	link(t, a, b)
	l, err := a.Listen(80)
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
	c := dialRetrying(t, b, net.JoinHostPort(a.Address().String(), "80"))
	defer func() { _ = c.Close() }()
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 5)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "hello" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
}

func TestDialFailsAtOnceWithoutAnyLink(t *testing.T) {
	a, b := newNode(t), newNode(t)
	start := time.Now()
	_, err := b.DialContext(context.Background(), "tcp", net.JoinHostPort(a.Address().String(), "80"))
	if !errors.Is(err, ErrNoLink) {
		t.Fatalf("dial without a link = %v, want ErrNoLink", err)
	}
	if time.Since(start) > time.Second {
		t.Errorf("dial without a link took %s", time.Since(start))
	}
}

func TestOwnsTellsYggdrasilAddressesFromOthers(t *testing.T) {
	for addr, want := range map[string]bool{
		"200:1234::1":  true,
		"301:abcd::5":  true,
		"192.168.1.10": false,
		"fd00::1":      false,
		"2001:db8::1":  false,
	} {
		if got := Owns(netip.MustParseAddr(addr)); got != want {
			t.Errorf("Owns(%s) = %t, want %t", addr, got, want)
		}
	}
}

func TestCloseEndsTheLinks(t *testing.T) {
	a, b := newNode(t), newNode(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		if c, err := l.Accept(); err == nil {
			_ = b.HandleConn(c, a.PublicKey())
		}
	}()
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = a.HandleConn(c, b.PublicKey())
		close(done)
	}()
	time.Sleep(200 * time.Millisecond)
	_ = a.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("HandleConn still runs after Close")
	}
}

func TestAddressForGivesTheAddressANodeGoesBy(t *testing.T) {
	n := newNode(t)
	if got := AddressFor(n.PublicKey()); got != n.Address() {
		t.Errorf("AddressFor = %s, the node goes by %s", got, n.Address())
	}
}

// counted counts the bytes written to a connection.
type counted struct {
	net.Conn
	n *atomic.Int64
}

func (c counted) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.n.Add(int64(n))
	return n, err
}

// linkCounted joins a and b like link, counting what a writes to b.
func linkCounted(t *testing.T, a, b *Node) *atomic.Int64 {
	t.Helper()
	ca, cb := net.Pipe()
	n := &atomic.Int64{}
	go func() { _ = a.HandleConn(counted{ca, n}, b.PublicKey()) }()
	go func() { _ = b.HandleConn(cb, a.PublicKey()) }()
	return n
}

func TestTrafficTakesADirectLinkPastAHub(t *testing.T) {
	a, b, hub := newNode(t), newNode(t), newNode(t)
	viaHub := linkCounted(t, a, hub)
	link(t, b, hub)
	direct := linkCounted(t, a, b)
	l, err := b.Listen(80)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		_, _ = io.Copy(io.Discard, c)
	}()
	c := dialRetrying(t, a, net.JoinHostPort(b.Address().String(), "80"))
	defer func() { _ = c.Close() }()
	beforeHub, beforeDirect := viaHub.Load(), direct.Load()
	if _, err := c.Write(make([]byte, 8<<20)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	hubBytes, directBytes := viaHub.Load()-beforeHub, direct.Load()-beforeDirect
	if directBytes < 8<<20 || hubBytes > 1<<20 {
		t.Errorf("8 MiB went %d bytes over the direct link and %d over the hub", directBytes, hubBytes)
	}
}
