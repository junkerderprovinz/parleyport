package punch

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// A member behind a NAT that maps each destination apart cannot be reached at
// the port the relay saw. It opens many sockets that each ping the peer with
// primeTTL, which gives every socket a mapping of its own without the ping
// reaching the peer's NAT, while the peer tries random ports on its public
// address. Whichever socket the peer meets first carries the link.

const (
	// probes is how many sockets a hard member opens. Against the 1,600 or
	// so random ports the peer tries, one of them is met in nearly every
	// punch.
	probes = 256
	// tries is how many random ports an easy member tries per ping round.
	tries = 20
	// probeEvery is how often each probe pings, to keep its mapping.
	probeEvery = time.Second
)

// hard reports whether the port's NAT showed the relay another port than the
// port's own, as a NAT does that maps each destination apart.
func (p *Port) hard() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reflected.IsValid() && p.reflected.Port() != p.Addr().Port()
}

// wild reports whether the port tries random ports on the peer: when its NAT
// keeps the port, so that a hard peer's probes can meet it.
func (p *Port) wild() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reflected.IsValid() && p.reflected.Port() == p.Addr().Port()
}

func public4(ip netip.Addr) bool {
	return ip.Is4() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified()
}

// randomPorts are n random ports on the public IPv4 candidates.
func randomPorts(candidates []netip.AddrPort, n int) []netip.AddrPort {
	var ips []netip.Addr
	for _, c := range candidates {
		if public4(c.Addr()) && !slices.Contains(ips, c.Addr()) {
			ips = append(ips, c.Addr())
		}
	}
	if len(ips) == 0 {
		return nil
	}
	out := make([]netip.AddrPort, n)
	for i := range out {
		out[i] = netip.AddrPortFrom(ips[i%len(ips)], uint16(1024+rand.IntN(65536-1024)))
	}
	return out
}

// probeSock is one probe: a socket of its own with QUIC on it.
type probeSock struct {
	udp *net.UDPConn
	tr  *quic.Transport
	ttl int
}

func (s *probeSock) close() {
	_ = s.tr.Close()
	_ = s.udp.Close()
}

// full puts the probe's TTL back, for the pong and the link that follow a
// meeting.
func (s *probeSock) full() {
	_ = ipv4.NewConn(s.udp).SetTTL(s.ttl)
	_ = ipv6.NewConn(s.udp).SetHopLimit(s.ttl)
}

func (p *Port) openProbe() (*probeSock, error) {
	u, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(p.Addr().Addr(), 0)))
	if err != nil {
		return nil, err
	}
	ttl, err := ipv4.NewConn(u).TTL()
	if err != nil {
		ttl = 64
	}
	_ = ipv4.NewConn(u).SetTTL(primeTTL)
	_ = ipv6.NewConn(u).SetHopLimit(primeTTL)
	return &probeSock{udp: u, tr: &quic.Transport{Conn: u}, ttl: ttl}, nil
}

// probe runs the hard member's side of a punch until ctx ends: it opens the
// probes, pings the peer's candidates from each and hands the first link that
// comes of one to out. A dial from a probe waits its turn.
func (p *Port) probe(ctx context.Context, token Token, peer ed25519.PublicKey, candidates []netip.AddrPort, turn chan struct{}, dial bool, out chan<- net.Conn) {
	targets := slices.DeleteFunc(slices.Clone(candidates), func(a netip.AddrPort) bool {
		return a.Addr().IsPrivate() || p.own(a)
	})
	if len(targets) == 0 {
		return
	}
	var (
		mu     sync.Mutex
		socks  []*probeSock
		winner *probeSock
		wg     sync.WaitGroup
	)
	defer func() {
		wg.Wait()
		for _, s := range socks {
			if s != winner {
				s.close()
			}
		}
	}()
	claim := func(s *probeSock) bool {
		mu.Lock()
		defer mu.Unlock()
		if winner == nil {
			winner = s
		}
		return winner == s
	}
	hand := func(s *probeSock, c *quic.Conn, st *quic.Stream) {
		if !claim(s) {
			_ = c.CloseWithError(0, "")
			return
		}
		select {
		case out <- &conn{Stream: st, c: c, done: s.close}:
		case <-ctx.Done():
			_ = c.CloseWithError(0, "")
			s.close()
		}
	}
	ping := punchPacket(punchPing, token)
	for range probes {
		s, err := p.openProbe()
		if err != nil {
			break
		}
		socks = append(socks, s)
		if !dial {
			ln, err := s.tr.Listen(p.probeTLS(peer), quicConfig())
			if err != nil {
				continue
			}
			wg.Go(func() {
				c, err := ln.Accept(ctx)
				if err != nil {
					return
				}
				st, err := c.AcceptStream(ctx)
				if err == nil {
					_, err = io.ReadFull(st, make([]byte, 1))
				}
				if err != nil {
					_ = c.CloseWithError(0, "")
					return
				}
				hand(s, c, st)
			})
		}
		wg.Go(func() { p.listenProbe(ctx, s, token, peer, turn, dial, hand) })
		for _, t := range targets {
			_, _ = s.tr.WriteTo(ping, net.UDPAddrFromAddrPort(t))
		}
	}
	t := time.NewTicker(probeEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		mu.Lock()
		won := winner != nil
		mu.Unlock()
		if won {
			<-ctx.Done()
			return
		}
		for _, s := range socks {
			for _, t := range targets {
				_, _ = s.tr.WriteTo(ping, net.UDPAddrFromAddrPort(t))
			}
		}
	}
}

// listenProbe answers the peer's pings on a probe. On the dialing side the
// first ping or pong from the peer is where it dials.
func (p *Port) listenProbe(ctx context.Context, s *probeSock, token Token, peer ed25519.PublicKey, turn chan struct{}, dial bool, hand func(*probeSock, *quic.Conn, *quic.Stream)) {
	buf := make([]byte, 1500)
	for {
		n, from, err := s.tr.ReadNonQUICPacket(ctx, buf)
		if err != nil {
			return
		}
		b := buf[:n]
		if n != punchSize || b[1] != 'P' || b[2] != 'P' || Token(b[4:]) != token {
			continue
		}
		s.full()
		if b[3] == punchPing {
			_, _ = s.tr.WriteTo(punchPacket(punchPong, token), from)
		}
		if !dial {
			continue
		}
		select {
		case turn <- struct{}{}:
		case <-ctx.Done():
			return
		}
		c, err := s.tr.Dial(ctx, from, clientTLS(p.cert, peer), quicConfig())
		if err != nil {
			<-turn
			continue
		}
		st, err := c.OpenStreamSync(ctx)
		if err == nil {
			_, err = st.Write([]byte{0})
		}
		if err != nil {
			_ = c.CloseWithError(0, "")
			<-turn
			continue
		}
		hand(s, c, st)
		return
	}
}

// probeTLS is the server side of a probe, which takes only the peer.
func (p *Port) probeTLS(peer ed25519.PublicKey) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{p.cert},
		NextProtos:   []string{alpn},
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAnyClientCert,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			k, err := peerKey(raw)
			if err != nil {
				return err
			}
			if !k.Equal(peer) {
				return errors.New("punch: a stranger dialed a probe")
			}
			return nil
		},
	}
}
