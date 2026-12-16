// Package sockstest runs a SOCKS5 proxy for tests that have to show where a
// connection went: it connects only the targets it has a route for and lists
// every target it was asked for, by the name the client gave.
package sockstest

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"
)

// Proxy is a SOCKS5 proxy on the loopback.
type Proxy struct {
	ln     net.Listener
	routes map[string]string

	mu    sync.Mutex
	asked []string
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup
}

// Start serves a proxy until the test ends. It refuses every target until
// Route names it.
func Start(t testing.TB) *Proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("sockstest: listen: %v", err)
	}
	p := &Proxy{ln: ln, routes: map[string]string{}, conns: map[net.Conn]struct{}{}}
	p.wg.Go(p.accept)
	t.Cleanup(p.close)
	return p
}

// Route has the proxy connect target, host and port as a client names it, to
// the address to.
func (p *Proxy) Route(target, to string) {
	p.mu.Lock()
	p.routes[target] = to
	p.mu.Unlock()
}

// URL is the proxy's address under scheme, such as socks5h.
func (p *Proxy) URL(scheme string) string {
	return scheme + "://" + p.ln.Addr().String()
}

// Asked lists every target a client asked the proxy for, in order.
func (p *Proxy) Asked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.asked)
}

func (p *Proxy) close() {
	_ = p.ln.Close()
	p.mu.Lock()
	for c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
	p.mu.Unlock()
	p.wg.Wait()
}

func (p *Proxy) accept() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		if !p.track(c) {
			return
		}
		p.wg.Go(func() { p.serve(c) })
	}
}

// track keeps c to be closed with the proxy, or closes it at once and reports
// false when the proxy is closing.
func (p *Proxy) track(c net.Conn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conns == nil {
		_ = c.Close()
		return false
	}
	p.conns[c] = struct{}{}
	return true
}

func (p *Proxy) untrack(c net.Conn) {
	_ = c.Close()
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

// The replies to a connect request, with a bound address of 0.0.0.0:0 that no
// client reads.
var (
	succeeded   = []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	unreachable = []byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0}
)

func (p *Proxy) serve(c net.Conn) {
	defer p.untrack(c)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	target, err := handshake(c)
	if err != nil {
		return
	}
	p.mu.Lock()
	p.asked = append(p.asked, target)
	to, ok := p.routes[target]
	p.mu.Unlock()
	if !ok {
		_, _ = c.Write(unreachable)
		return
	}
	up, err := net.Dial("tcp", to)
	if err != nil {
		_, _ = c.Write(unreachable)
		return
	}
	if !p.track(up) {
		return
	}
	defer p.untrack(up)
	if _, err := c.Write(succeeded); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, c)
		_ = up.Close()
		close(done)
	}()
	_, _ = io.Copy(c, up)
	_ = c.Close()
	<-done
}

// handshake takes a client's greeting without authentication and its connect
// request, and returns the target it names.
func handshake(c net.Conn) (string, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(c, head); err != nil {
		return "", err
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", err
	}
	if head[0] != 5 || !slices.Contains(methods, 0) {
		_, _ = c.Write([]byte{5, 0xff})
		return "", errors.New("sockstest: no SOCKS5 greeting without authentication")
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return "", err
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil {
		return "", err
	}
	if req[0] != 5 || req[1] != 1 {
		return "", errors.New("sockstest: not a connect request")
	}
	var host string
	switch req[3] {
	case 1, 4:
		raw := make([]byte, 4*int(req[3]))
		if _, err := io.ReadFull(c, raw); err != nil {
			return "", err
		}
		addr, _ := netip.AddrFromSlice(raw)
		host = addr.String()
	case 3:
		n := make([]byte, 1)
		if _, err := io.ReadFull(c, n); err != nil {
			return "", err
		}
		name := make([]byte, n[0])
		if _, err := io.ReadFull(c, name); err != nil {
			return "", err
		}
		host = string(name)
	default:
		return "", errors.New("sockstest: unknown address type")
	}
	port := make([]byte, 2)
	if _, err := io.ReadFull(c, port); err != nil {
		return "", err
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port)))), nil
}
