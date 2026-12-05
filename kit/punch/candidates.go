package punch

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"time"
)

// reflectTimeout bounds the wait for the relay's STUN answer.
const reflectTimeout = 2 * time.Second

// Candidates are the addresses the port may be reached at, IPv6 first: its
// own on every interface, the one the gateway forwards after Map, and the one
// the STUN server at stun sees, unless stun is the zero address.
func (p *Port) Candidates(ctx context.Context, stun netip.AddrPort) []netip.AddrPort {
	port := p.Addr().Port()
	var out []netip.AddrPort
	if bound := p.Addr().Addr(); !bound.IsUnspecified() {
		out = append(out, p.Addr())
	} else {
		out = append(out, hostAddrs(port)...)
	}
	p.mu.Lock()
	if p.mapped.IsValid() {
		out = append(out, p.mapped)
	}
	p.mu.Unlock()
	if stun.IsValid() {
		if addr, err := Reflect(&stunConn{p: p, ctx: ctx}, stun, reflectTimeout); err == nil {
			out = append(out, addr)
			p.mu.Lock()
			p.reflected = addr
			p.mu.Unlock()
		}
	}
	return order(out)
}

// hostAddrs is port on every address of the interfaces that are up, without
// the link-local ones, which need a zone the peer cannot know.
func hostAddrs(port uint16) []netip.AddrPort {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.AddrPort
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
			continue
		}
		out = append(out, netip.AddrPortFrom(ip, port))
	}
	return out
}

// order puts global IPv6 addresses first, since they need no NAT to cross,
// then the rest, without repeats.
func order(addrs []netip.AddrPort) []netip.AddrPort {
	rank := func(a netip.AddrPort) int {
		ip := a.Addr()
		switch {
		case ip.Is6() && ip.IsGlobalUnicast() && !ip.IsPrivate():
			return 0
		case ip.IsLoopback():
			return 2
		}
		return 1
	}
	slices.SortStableFunc(addrs, func(a, b netip.AddrPort) int { return rank(a) - rank(b) })
	return slices.Compact(addrs)
}

// stunConn lets Reflect talk through the port's QUIC transport, which reads
// the socket itself and passes on what is not QUIC.
type stunConn struct {
	p        *Port
	ctx      context.Context
	deadline time.Time
}

func (c *stunConn) WriteTo(b []byte, addr net.Addr) (int, error) { return c.p.tr.WriteTo(b, addr) }

func (c *stunConn) ReadFrom(b []byte) (int, net.Addr, error) {
	ctx := c.ctx
	if !c.deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, c.deadline)
		defer cancel()
	}
	select {
	case pk := <-c.p.stun:
		return copy(b, pk.b), net.UDPAddrFromAddrPort(pk.from), nil
	case <-ctx.Done():
		return 0, nil, ctx.Err()
	}
}

func (c *stunConn) SetReadDeadline(t time.Time) error { c.deadline = t; return nil }
func (c *stunConn) SetDeadline(t time.Time) error     { c.deadline = t; return nil }
func (c *stunConn) SetWriteDeadline(time.Time) error  { return nil }
func (c *stunConn) LocalAddr() net.Addr               { return c.p.udp.LocalAddr() }
func (c *stunConn) Close() error                      { return nil }
