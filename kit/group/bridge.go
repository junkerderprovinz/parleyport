package group

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"

	"github.com/junkerderprovinz/parleyport/kit/relay"
)

// A member reachable through the relay alone takes streams and uploads over
// a bridge: the caller sends it a token in an ordinary call, both open the
// relay's bridge with it, and the direct protocol runs across as it would on
// the local network, sealed and signed end to end.

const (
	bridgePath = internalPrefix + "bridge"
	// bridgeBase stands for the member at the other end of a bridge, whose
	// own address does not matter there.
	bridgeBase = "http://bridge"
	// maxBridges is how many bridges an instance serves at once.
	maxBridges = 2 * maxStreams
)

// bridgeTo opens a bridge to member id and returns a client whose every
// request goes across it, once. The bridge is at the relay the call asking
// for it goes over, where the member opens its end.
func (g *Group) bridgeTo(ctx context.Context, id string) (*http.Client, error) {
	via := g.client
	if on := g.relaysTo(id); len(on) > 0 {
		via = on[0]
	}
	if via == nil {
		return nil, errNoRoute
	}
	token := make([]byte, 32)
	_, _ = rand.Read(token)
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	type opened struct {
		c   net.Conn
		err error
	}
	got := make(chan opened, 1)
	go func() {
		c, err := via.Bridge(ctx, token, false)
		got <- opened{c, err}
	}()
	status, body, err := g.callOn(ctx, via, id, http.MethodPost, bridgePath, token)
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("%s answered the bridge with HTTP %d: %s", id, status, body)
	}
	if err != nil {
		cancel()
		if o := <-got; o.c != nil {
			_ = o.c.Close()
		}
		return nil, err
	}
	o := <-got
	if o.err != nil {
		return nil, o.err
	}
	var once sync.Once
	transport := &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			var c net.Conn
			once.Do(func() { c = o.c })
			if c == nil {
				return nil, errors.New("group: a bridge carries one request")
			}
			return c, nil
		},
		DisableKeepAlives:     true,
		ExpectContinueTimeout: callTimeout,
	}
	return &http.Client{Transport: transport, CheckRedirect: g.hc.CheckRedirect}, nil
}

// serveBridge opens the serving end of the bridge a member asked for with
// token at relay via and answers the direct call that comes across it.
func (g *Group) serveBridge(via *relay.Client, token []byte) (int, []byte) {
	if len(token) != 32 {
		return http.StatusBadRequest, nil
	}
	if via == nil || g.stream == nil && g.upload == nil {
		return http.StatusNotFound, nil
	}
	select {
	case g.bridging <- struct{}{}:
	default:
		return http.StatusServiceUnavailable, nil
	}
	g.wg.Go(func() {
		defer func() { <-g.bridging }()
		ctx, cancel := context.WithTimeout(g.ctx, callTimeout)
		c, err := via.Bridge(ctx, token, true)
		cancel()
		if err != nil {
			return
		}
		ln := &oneConn{c: c, closed: make(chan struct{})}
		srv := &http.Server{
			Handler:           g.directMux(),
			ReadHeaderTimeout: directHeaderTimeout,
			IdleTimeout:       directIdle,
			MaxHeaderBytes:    maxDirectHeaderBytes,
			ErrorLog:          log.New(io.Discard, "", 0),
		}
		stop := context.AfterFunc(g.ctx, func() { _ = srv.Close() })
		defer stop()
		_ = srv.Serve(ln)
	})
	return http.StatusOK, nil
}

func (g *Group) directMux() http.Handler {
	mux := http.NewServeMux()
	mux.Handle(DirectPath, g.DirectHandler())
	return mux
}

// oneConn is a listener that hands out one connection and is done once that
// connection closes.
type oneConn struct {
	mu     sync.Mutex
	c      net.Conn
	closed chan struct{}
	once   sync.Once
}

func (l *oneConn) Accept() (net.Conn, error) {
	l.mu.Lock()
	c := l.c
	l.c = nil
	l.mu.Unlock()
	if c != nil {
		return &closing{Conn: c, done: l.Close}, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *oneConn) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *oneConn) Addr() net.Addr { return bridgeAddr{} }

type closing struct {
	net.Conn
	done func() error
}

func (c *closing) Close() error {
	_ = c.done()
	return c.Conn.Close()
}

type bridgeAddr struct{}

func (bridgeAddr) Network() string { return "bridge" }
func (bridgeAddr) String() string  { return "bridge" }
