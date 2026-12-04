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

// startYggdrasil starts the node of a group on its own relay, its listener
// and the loop that keeps it linked to the relay.
func (g *Group) startYggdrasil(key ed25519.PrivateKey) error {
	node, err := ygg.New(key)
	if err != nil {
		return err
	}
	l, err := node.Listen(widePort)
	if err != nil {
		_ = node.Close()
		return err
	}
	mux := http.NewServeMux()
	mux.Handle(DirectPath, g.DirectHandler())
	g.ygg = node
	g.openPort(key)
	g.wideSrv = &http.Server{Handler: mux, ReadHeaderTimeout: callTimeout}
	g.wg.Go(func() { _ = g.wideSrv.Serve(l) })
	g.wg.Go(func() { g.keepLinked(key) })
	return nil
}

// stopYggdrasil ends the node, its listener and every link.
func (g *Group) stopYggdrasil() {
	if g.ygg == nil {
		return
	}
	_ = g.wideSrv.Close()
	if g.port != nil {
		_ = g.port.Close()
	}
	_ = g.ygg.Close()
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
				g.linkedUp()
				_ = g.ygg.HandleConn(conn, hub)
				g.stir()
				wait = linkRetry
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

// linkedUp has every member asked for its Yggdrasil address once the link
// that is starting counts, since this instance can then use theirs and tell
// its own.
func (g *Group) linkedUp() {
	g.mu.Lock()
	clear(g.wideAsked)
	g.mu.Unlock()
	g.wg.Go(func() {
		for !g.linked() {
			select {
			case <-g.ctx.Done():
				return
			case <-time.After(10 * time.Millisecond):
			}
		}
		g.poke()
	})
}

// linked reports whether the node has a link to carry calls over.
func (g *Group) linked() bool {
	return g.ygg != nil && g.ygg.Links() > 0
}

// wideURL is where this instance takes direct calls over Yggdrasil, "" while
// it has no link.
func (g *Group) wideURL() string {
	if !g.linked() {
		return ""
	}
	return "http://" + net.JoinHostPort(g.ygg.Address().String(), strconv.Itoa(widePort))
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

// noteWide records u as where member id takes calls over Yggdrasil.
func (g *Group) noteWide(id, u string) {
	base, ok := wideBase(u)
	if !ok || id == g.self {
		return
	}
	g.mu.Lock()
	g.wide[id] = base
	g.mu.Unlock()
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
	if g.ygg == nil {
		return nil, ygg.ErrNoLink
	}
	ctx, cancel := context.WithTimeout(ctx, directDialTimeout)
	defer cancel()
	return g.ygg.DialContext(ctx, network, addr)
}
