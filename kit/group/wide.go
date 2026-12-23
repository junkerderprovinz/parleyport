package group

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/punch"
	"github.com/junkerderprovinz/parleyport/kit/relay"
	"github.com/junkerderprovinz/parleyport/kit/ygg"
)

// A group on a relay of its own runs an Yggdrasil node, linked to the relay's
// node for the group, and takes direct calls on its Yggdrasil address too. A
// member out of reach on the network is called there before the relay
// carries the call, which lifts the relay's limit on the size of an answer
// and lets streams and uploads go without a bridge.

const (
	// widePort is where a group takes direct calls on its Yggdrasil
	// address. The address is the group's alone, so the port is free.
	widePort = 80

	linkRetry    = time.Second
	linkRetryMax = time.Minute
	// oldRelayRetry is how long a group waits before it asks a relay without
	// Yggdrasil nodes again, which an update may have brought.
	oldRelayRetry = 30 * time.Minute
)

// wideNode is what a group runs once its relay links it to Yggdrasil: the
// node, the server for direct calls on its address and the port it punches
// from, nil when it has none.
type wideNode struct {
	node *ygg.Node
	srv  *http.Server
	port *punch.Port
}

// startYggdrasil starts the loop that links a group to its relay's node. The
// node itself comes up with the first link, so a relay without nodes costs
// the group nothing.
func (g *Group) startYggdrasil(key ed25519.PrivateKey) {
	g.wg.Go(func() { g.keepLinked(key) })
}

// nodeUp starts the node, its listener and its port, unless they run
// already or the group is closing.
func (g *Group) nodeUp(key ed25519.PrivateKey) (*wideNode, error) {
	g.yggMu.Lock()
	defer g.yggMu.Unlock()
	if w := g.yggUp.Load(); w != nil {
		return w, nil
	}
	if err := g.ctx.Err(); err != nil {
		return nil, err
	}
	node, err := ygg.New(key)
	if err != nil {
		return nil, err
	}
	l, err := node.Listen(widePort)
	if err != nil {
		_ = node.Close()
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle(DirectPath, g.DirectHandler())
	w := &wideNode{node: node, srv: &http.Server{Handler: mux, ReadHeaderTimeout: callTimeout}, port: g.openPort(key)}
	g.wg.Go(func() { _ = w.srv.Serve(l) })
	g.yggUp.Store(w)
	return w, nil
}

// stopYggdrasil ends the node, its listener, its port and every link.
func (g *Group) stopYggdrasil() {
	g.yggMu.Lock()
	defer g.yggMu.Unlock()
	w := g.yggUp.Swap(nil)
	if w == nil {
		return
	}
	_ = w.srv.Close()
	if w.port != nil {
		_ = w.port.Close()
	}
	_ = w.node.Close()
}

// node is the group's Yggdrasil node, nil while none runs.
func (g *Group) node() *ygg.Node {
	if w := g.yggUp.Load(); w != nil {
		return w.node
	}
	return nil
}

// punchPort is the port the group punches from, nil while it has none.
func (g *Group) punchPort() *punch.Port {
	if w := g.yggUp.Load(); w != nil {
		return w.port
	}
	return nil
}

// keepLinked links the node to the relay's node for the group and links it
// again whenever the link ends, until the group closes.
func (g *Group) keepLinked(key ed25519.PrivateKey) {
	wait := linkRetry
	for {
		if g.client.Connected() {
			ctx, cancel := context.WithTimeout(g.ctx, callTimeout)
			conn, hub, err := g.client.Yggdrasil(ctx, key)
			cancel()
			switch {
			case err == nil:
				w, uerr := g.nodeUp(key)
				if uerr != nil {
					_ = conn.Close()
					wait = linkRetryMax
					break
				}
				g.linkedUp()
				up := time.Now()
				_ = w.node.HandleConn(conn, hub)
				g.stir()
				wait = relinkWait(wait, time.Since(up))
			case errors.Is(err, relay.ErrNoYggdrasil):
				wait = oldRelayRetry
			default:
				wait = min(2*wait, linkRetryMax)
			}
		}
		select {
		case <-g.ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// relinkWait is how long to wait before linking again after a link that held
// for held. A link that ends soon is no reason to hammer the relay.
func relinkWait(wait, held time.Duration) time.Duration {
	if held >= linkRetryMax {
		return linkRetry
	}
	return min(2*wait, linkRetryMax)
}

// linkedUp has every member asked for its Yggdrasil address once the link
// that is starting counts, since this instance can then use theirs and tell
// its own.
func (g *Group) linkedUp() {
	g.mu.Lock()
	clear(g.wideAsked)
	g.mu.Unlock()
	if !g.linkWaiting.CompareAndSwap(false, true) {
		return
	}
	g.wg.Go(func() {
		for !g.linked() {
			select {
			case <-g.ctx.Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
		g.linkWaiting.Store(false)
		g.poke()
	})
}

// linked reports whether the node has a link to carry calls over.
func (g *Group) linked() bool {
	n := g.node()
	return n != nil && n.Links() > 0
}

// wideURL is where this instance takes direct calls over Yggdrasil, "" while
// it has no link.
func (g *Group) wideURL() string {
	n := g.node()
	if n == nil || n.Links() == 0 {
		return ""
	}
	return "http://" + net.JoinHostPort(n.Address().String(), strconv.Itoa(widePort))
}

// isWide reports whether u is an address on Yggdrasil.
func isWide(u string) bool {
	_, ok := wideBase(u)
	return ok
}

// wideBase is u cut to scheme, host and port when it is a plain HTTP address
// on Yggdrasil.
func wideBase(u string) (string, bool) {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "http" || p.User != nil {
		return "", false
	}
	ip, err := netip.ParseAddr(p.Hostname())
	if err != nil || !ygg.Owns(ip) {
		return "", false
	}
	return "http://" + net.JoinHostPort(ip.String(), portOf(p)), true
}

// noteWide records u as where member id takes calls over Yggdrasil. An address
// the group did not know lets it punch a link to the member.
func (g *Group) noteWide(id, u string) {
	base, ok := wideBase(u)
	if !ok || id == g.self {
		return
	}
	g.mu.Lock()
	known := g.wide[id] == base
	g.wide[id] = base
	g.mu.Unlock()
	if !known {
		g.poke()
	}
}

// wideOf is the Yggdrasil address of member id, "" for none.
func (g *Group) wideOf(id string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.wide[id]
}

// dialDirect dials an address on Yggdrasil through the node and any other
// address on the network.
func (g *Group) dialDirect(ctx context.Context, network, addr string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil || !ygg.Owns(ap.Addr()) {
		return (&net.Dialer{Timeout: directDialTimeout}).DialContext(ctx, network, addr)
	}
	n := g.node()
	if n == nil {
		return nil, ygg.ErrNoLink
	}
	ctx, cancel := context.WithTimeout(ctx, directDialTimeout)
	defer cancel()
	return n.DialContext(ctx, network, addr)
}
