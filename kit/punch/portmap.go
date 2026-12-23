package punch

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"time"

	"github.com/huin/goupnp/dcps/internetgateway2"
)

// A router that forwards a port to the member makes a punch unnecessary on
// its side. PCP and NAT-PMP ask the gateway on port 5351, UPnP finds it on
// its own.

const (
	gatewayPort  = 5351
	mapLifetime  = 2 * time.Hour
	mapAttempts  = 3
	mapReadLimit = 1100
)

var errNoMapping = errors.New("punch: the gateway mapped no port")

// Map asks the gateway to forward a port to this one, by PCP, then NAT-PMP,
// then UPnP, and keeps the mapping alive until the port closes. It returns
// the address the mapping is reached at.
func (p *Port) Map(ctx context.Context) (netip.AddrPort, error) {
	internal := p.Addr().Port()
	for _, gw := range gateways() {
		gwp := netip.AddrPortFrom(gw, gatewayPort)
		for _, try := range []func(context.Context, netip.AddrPort, uint16, time.Duration) (netip.AddrPort, time.Duration, error){mapPCP, mapNATPMP} {
			ext, life, err := try(ctx, gwp, internal, mapLifetime)
			if err == nil {
				p.setMapped(ext)
				p.wg.Go(func() { p.renew(gwp, internal, life, try) })
				return ext, nil
			}
		}
	}
	if ext, err := mapUPnP(ctx, internal); err == nil {
		p.setMapped(ext)
		return ext, nil
	}
	return netip.AddrPort{}, errNoMapping
}

func (p *Port) setMapped(addr netip.AddrPort) {
	p.mu.Lock()
	p.mapped = addr
	p.mu.Unlock()
}

// renew asks for the mapping again halfway through each lifetime, at most once
// a minute since a gateway may grant one of zero, and gives it back when the
// port closes.
func (p *Port) renew(gw netip.AddrPort, internal uint16, life time.Duration, try func(context.Context, netip.AddrPort, uint16, time.Duration) (netip.AddrPort, time.Duration, error)) {
	for {
		select {
		case <-p.ctx.Done():
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_, _, _ = try(ctx, gw, internal, 0)
			cancel()
			return
		case <-time.After(max(life/2, time.Minute)):
		}
		ctx, cancel := context.WithTimeout(p.ctx, 5*time.Second)
		if _, l, err := try(ctx, gw, internal, mapLifetime); err == nil {
			life = l
		}
		cancel()
	}
}

// gateways are the addresses that may be the gateway: the first host of each
// private IPv4 network this host is on.
func gateways() []netip.Addr {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var nets []*net.IPNet
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			nets = append(nets, n)
		}
	}
	return firstHosts(nets)
}

func firstHosts(nets []*net.IPNet) []netip.Addr {
	var out []netip.Addr
	for _, n := range nets {
		ip, ok := netip.AddrFromSlice(n.IP.Mask(n.Mask))
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if !ip.Is4() || !ip.IsPrivate() {
			continue
		}
		out = append(out, ip.Next())
	}
	return out
}

// exchange sends req to gw until an answer comes that accept takes.
func exchange(ctx context.Context, gw netip.AddrPort, req []byte, accept func([]byte) bool) ([]byte, net.Addr, error) {
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(gw))
	if err != nil {
		return nil, nil, err
	}
	defer c.Close() //nolint:errcheck // nothing was written that a close could lose
	local := c.LocalAddr()
	buf := make([]byte, mapReadLimit)
	wait := 250 * time.Millisecond
	for range mapAttempts {
		if _, err := c.Write(req); err != nil {
			return nil, nil, err
		}
		deadline := time.Now().Add(wait)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		_ = c.SetReadDeadline(deadline)
		for {
			n, err := c.Read(buf)
			if err != nil {
				break
			}
			if accept(buf[:n]) {
				return buf[:n], local, nil
			}
		}
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		wait *= 2
	}
	return nil, nil, errNoMapping
}

// mapPCP asks for a UDP mapping by PCP (RFC 6887). A lifetime of 0 gives the
// mapping back.
func mapPCP(ctx context.Context, gw netip.AddrPort, internal uint16, lifetime time.Duration) (netip.AddrPort, time.Duration, error) {
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(gw))
	if err != nil {
		return netip.AddrPort{}, 0, err
	}
	client := c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().As16()
	_ = c.Close()
	var nonce [12]byte
	_, _ = rand.Read(nonce[:])
	req := make([]byte, 60)
	req[0], req[1] = 2, 1
	binary.BigEndian.PutUint32(req[4:], uint32(lifetime/time.Second))
	copy(req[8:24], client[:])
	copy(req[24:36], nonce[:])
	req[36] = 17
	binary.BigEndian.PutUint16(req[40:], internal)
	resp, _, err := exchange(ctx, gw, req, func(b []byte) bool {
		return len(b) >= 60 && b[0] == 2 && b[1] == 0x81 && [12]byte(b[24:36]) == nonce
	})
	if err != nil {
		return netip.AddrPort{}, 0, err
	}
	if code := resp[3]; code != 0 {
		return netip.AddrPort{}, 0, fmt.Errorf("punch: PCP refused the mapping with code %d", code)
	}
	ip := netip.AddrFrom16([16]byte(resp[44:60])).Unmap()
	life := time.Duration(binary.BigEndian.Uint32(resp[4:])) * time.Second
	return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(resp[42:])), life, nil
}

// mapNATPMP asks for a UDP mapping by NAT-PMP (RFC 6886). A lifetime of 0
// gives the mapping back.
func mapNATPMP(ctx context.Context, gw netip.AddrPort, internal uint16, lifetime time.Duration) (netip.AddrPort, time.Duration, error) {
	resp, _, err := exchange(ctx, gw, []byte{0, 0}, func(b []byte) bool { return len(b) >= 12 && b[1] == 128 })
	if err != nil {
		return netip.AddrPort{}, 0, err
	}
	if code := binary.BigEndian.Uint16(resp[2:]); code != 0 {
		return netip.AddrPort{}, 0, fmt.Errorf("punch: NAT-PMP refused the address with code %d", code)
	}
	ip := netip.AddrFrom4([4]byte(resp[8:12]))
	req := make([]byte, 12)
	req[1] = 1
	binary.BigEndian.PutUint16(req[4:], internal)
	binary.BigEndian.PutUint16(req[6:], internal)
	binary.BigEndian.PutUint32(req[8:], uint32(lifetime/time.Second))
	resp, _, err = exchange(ctx, gw, req, func(b []byte) bool {
		return len(b) >= 16 && b[1] == 129 && binary.BigEndian.Uint16(b[8:]) == internal
	})
	if err != nil {
		return netip.AddrPort{}, 0, err
	}
	if code := binary.BigEndian.Uint16(resp[2:]); code != 0 {
		return netip.AddrPort{}, 0, fmt.Errorf("punch: NAT-PMP refused the mapping with code %d", code)
	}
	life := time.Duration(binary.BigEndian.Uint32(resp[12:])) * time.Second
	return netip.AddrPortFrom(ip, binary.BigEndian.Uint16(resp[10:])), life, nil
}

// mapUPnP asks an internet gateway found by SSDP for a UDP mapping. UPnP
// leases are renewed by asking again, which Map's callers do on every punch.
func mapUPnP(ctx context.Context, internal uint16) (netip.AddrPort, error) {
	clients, _, err := internetgateway2.NewWANIPConnection1ClientsCtx(ctx)
	if err != nil || len(clients) == 0 {
		return netip.AddrPort{}, errNoMapping
	}
	for _, c := range clients {
		loc := c.Location
		if loc == nil {
			continue
		}
		local, err := localAddrTowards(loc)
		if err != nil {
			continue
		}
		ext, err := c.GetExternalIPAddressCtx(ctx)
		if err != nil {
			continue
		}
		ip, err := netip.ParseAddr(ext)
		if err != nil {
			continue
		}
		err = c.AddPortMappingCtx(ctx, "", internal, "UDP", internal, local.String(), true, "ParleyPort", uint32(mapLifetime/time.Second))
		if err == nil {
			return netip.AddrPortFrom(ip, internal), nil
		}
	}
	return netip.AddrPort{}, errNoMapping
}

// localAddrTowards is this host's address on the way to the gateway at loc.
func localAddrTowards(loc *url.URL) (netip.Addr, error) {
	c, err := net.Dial("udp", net.JoinHostPort(loc.Hostname(), "1900"))
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close() //nolint:errcheck // nothing was written
	return c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap(), nil
}
