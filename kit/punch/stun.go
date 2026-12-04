// Package punch opens a direct path between two members behind NAT: it learns
// the addresses a member can be reached at, has both members send to each
// other's at once so their NATs let the answers in, and runs QUIC over the
// first path that carries packets both ways.
package punch

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"time"
)

// STUN as RFC 5389 has it, the binding request and its answer alone: enough
// for a member to learn the address and port its NAT shows the relay.

const (
	stunMagic       = 0x2112a442
	stunHeader      = 20
	bindingReq      = 0x0001
	bindingOK       = 0x0101
	attrXORMapped   = 0x0020
	familyIPv4      = 0x01
	familyIPv6      = 0x02
	maxSTUNSize     = 548
	reflectAttempts = 3
)

var errNoReflection = errors.New("punch: no STUN answer")

func bindingRequest(id [12]byte) []byte {
	b := make([]byte, stunHeader)
	binary.BigEndian.PutUint16(b[0:], bindingReq)
	binary.BigEndian.PutUint32(b[4:], stunMagic)
	copy(b[8:], id[:])
	return b
}

func bindingResponse(id [12]byte, addr netip.AddrPort) []byte {
	ip := addr.Addr().Unmap()
	family, raw := byte(familyIPv4), ip.AsSlice()
	if ip.Is6() {
		family = familyIPv6
	}
	value := make([]byte, 4+len(raw))
	value[1] = family
	binary.BigEndian.PutUint16(value[2:], addr.Port()^uint16(stunMagic>>16))
	xor := make([]byte, 16)
	binary.BigEndian.PutUint32(xor, stunMagic)
	copy(xor[4:], id[:])
	for i := range raw {
		value[4+i] = raw[i] ^ xor[i]
	}
	b := make([]byte, stunHeader+4+len(value))
	binary.BigEndian.PutUint16(b[0:], bindingOK)
	binary.BigEndian.PutUint16(b[2:], uint16(4+len(value)))
	binary.BigEndian.PutUint32(b[4:], stunMagic)
	copy(b[8:], id[:])
	binary.BigEndian.PutUint16(b[20:], attrXORMapped)
	binary.BigEndian.PutUint16(b[22:], uint16(len(value)))
	copy(b[24:], value)
	return b
}

// isBindingRequest reports whether b is a binding request, and its
// transaction id.
func isBindingRequest(b []byte) ([12]byte, bool) {
	var id [12]byte
	if len(b) < stunHeader || binary.BigEndian.Uint16(b[0:]) != bindingReq ||
		binary.BigEndian.Uint32(b[4:]) != stunMagic || int(binary.BigEndian.Uint16(b[2:]))+stunHeader != len(b) {
		return id, false
	}
	copy(id[:], b[8:20])
	return id, true
}

func parseResponse(b []byte, id [12]byte) (netip.AddrPort, error) {
	if len(b) < stunHeader || binary.BigEndian.Uint16(b[0:]) != bindingOK ||
		binary.BigEndian.Uint32(b[4:]) != stunMagic || [12]byte(b[8:20]) != id {
		return netip.AddrPort{}, errNoReflection
	}
	attrs := b[stunHeader:]
	for len(attrs) >= 4 {
		typ, n := binary.BigEndian.Uint16(attrs), int(binary.BigEndian.Uint16(attrs[2:]))
		if 4+n > len(attrs) {
			break
		}
		value := attrs[4 : 4+n]
		if typ == attrXORMapped && n >= 8 {
			port := binary.BigEndian.Uint16(value[2:]) ^ uint16(stunMagic>>16)
			xor := make([]byte, 16)
			binary.BigEndian.PutUint32(xor, stunMagic)
			copy(xor[4:], id[:])
			raw := value[4:]
			if (value[1] == familyIPv4 && len(raw) == 4) || (value[1] == familyIPv6 && len(raw) == 16) {
				ip := make([]byte, len(raw))
				for i := range raw {
					ip[i] = raw[i] ^ xor[i]
				}
				addr, _ := netip.AddrFromSlice(ip)
				return netip.AddrPortFrom(addr, port), nil
			}
		}
		attrs = attrs[(4+n+3)&^3:]
	}
	return netip.AddrPort{}, errNoReflection
}

// ServeSTUN answers binding requests on c until c is closed. Anything else
// gets no answer, so the responder cannot be used to reflect traffic at
// somebody.
func ServeSTUN(c net.PacketConn) error {
	buf := make([]byte, maxSTUNSize)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return err
		}
		id, ok := isBindingRequest(buf[:n])
		if !ok {
			continue
		}
		addr, err := netip.ParseAddrPort(from.String())
		if err != nil {
			continue
		}
		_, _ = c.WriteTo(bindingResponse(id, addr), from)
	}
}

// Reflect asks the STUN server at server which address c's packets come from.
// It reads from c itself, so nothing else may read c meanwhile.
func Reflect(c net.PacketConn, server netip.AddrPort, timeout time.Duration) (netip.AddrPort, error) {
	var id [12]byte
	if _, err := rand.Read(id[:]); err != nil {
		return netip.AddrPort{}, err
	}
	to := net.UDPAddrFromAddrPort(server)
	req := bindingRequest(id)
	buf := make([]byte, maxSTUNSize)
	deadline := time.Now().Add(timeout)
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	for attempt := range reflectAttempts {
		if _, err := c.WriteTo(req, to); err != nil {
			return netip.AddrPort{}, err
		}
		wait := min(time.Until(deadline), timeout/reflectAttempts*time.Duration(attempt+1))
		_ = c.SetReadDeadline(time.Now().Add(wait))
		for {
			n, _, err := c.ReadFrom(buf)
			if err != nil {
				break
			}
			if addr, err := parseResponse(buf[:n], id); err == nil {
				return addr, nil
			}
		}
		if time.Now().After(deadline) {
			break
		}
	}
	return netip.AddrPort{}, errNoReflection
}
