package punch

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

const (
	alpn = "parleyport-link"

	// pingEvery is how often a punch sends to every candidate of the peer.
	pingEvery = 100 * time.Millisecond
	// guessAfter is when a punch that met nobody yet starts guessing the
	// ports a NAT that maps each destination apart gives the peer.
	guessAfter = 2 * time.Second
	// guessSpread is how far around a reflected port the guessing goes.
	guessSpread = 32
	// answerHold is how long the answering side pings with primeTTL unless
	// the dialer reaches it first.
	answerHold = time.Second
	// primeTTL lets a ping pass a home router and a NAT in front of it, and
	// on the internet dies long before the peer's NAT.
	primeTTL = 3

	tokenSize = 16
)

// Punch packets begin with a zero byte, which QUIC leaves to the reader, and
// "PP", which no STUN message has in its second and third byte.
const (
	punchPing byte = 1
	punchPong byte = 2
	punchSize      = 4 + tokenSize
)

var (
	// ErrNoPath is the error for a punch that found no path both ways.
	ErrNoPath = errors.New("punch: no path to the peer")
	errClosed = errors.New("punch: the port is closed")
)

// Token names one punch on both sides. It travels with the candidates, sealed
// between the members, so only the peer can answer a punch.
type Token [tokenSize]byte

// NewToken draws a token for a punch.
func NewToken() Token {
	var t Token
	_, _ = rand.Read(t[:])
	return t
}

// Port is one member's UDP socket for direct paths. Every punch of the member
// goes out from it, so a peer that reached it once reaches it again, and QUIC
// runs on it for every link that comes of a punch.
type Port struct {
	key  ed25519.PrivateKey
	udp  *net.UDPConn
	tr   *quic.Transport
	ln   *quic.Listener
	cert tls.Certificate

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	// ttl keeps one low-TTL send at a time, since the TTL is the socket's.
	ttl sync.Mutex

	mu       sync.Mutex
	sessions map[Token]*session
	waiting  map[string]chan *quic.Conn
	stun     chan packet
	// mapped is where the gateway forwards to the port, if Map got it to.
	mapped netip.AddrPort
	// reflected is where the relay last saw the port.
	reflected netip.AddrPort
}

type packet struct {
	b    []byte
	from netip.AddrPort
}

// session is one punch on its way.
type session struct {
	pong chan netip.AddrPort
	// seen takes the addresses the peer's pings come from. Behind a NAT that
	// maps each destination apart they are the only ones that answer.
	seen chan netip.AddrPort
}

// Listen opens a port on addr ("" for any address and a free port) for the
// node holding key.
func Listen(key ed25519.PrivateKey, addr string) (*Port, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	conn, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, fmt.Errorf("punch: open a UDP port: %w", err)
	}
	cert, err := certificate(key)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	p := &Port{
		key: key, udp: conn, tr: &quic.Transport{Conn: conn}, cert: cert,
		ctx: ctx, cancel: cancel,
		sessions: map[Token]*session{}, waiting: map[string]chan *quic.Conn{},
		stun: make(chan packet, 4),
	}
	p.ln, err = p.tr.Listen(p.serverTLS(), quicConfig())
	if err != nil {
		cancel()
		_ = conn.Close()
		return nil, fmt.Errorf("punch: listen for QUIC: %w", err)
	}
	p.wg.Go(p.readPackets)
	p.wg.Go(p.accept)
	return p, nil
}

// Addr is the address the port is bound to.
func (p *Port) Addr() netip.AddrPort {
	return p.udp.LocalAddr().(*net.UDPAddr).AddrPort()
}

// Close ends every link the port carries and frees the socket.
func (p *Port) Close() error {
	p.cancel()
	_ = p.ln.Close()
	err := p.tr.Close()
	_ = p.udp.Close()
	p.wg.Wait()
	return err
}

func quicConfig() *quic.Config {
	return &quic.Config{
		KeepAlivePeriod:            10 * time.Second,
		MaxIdleTimeout:             40 * time.Second,
		InitialStreamReceiveWindow: 1 << 20,
		MaxStreamReceiveWindow:     16 << 20,
		MaxConnectionReceiveWindow: 32 << 20,
	}
}

// certificate is a self-signed certificate for key. Its key is all a peer
// checks, against the one the punch named.
func certificate(key ed25519.PrivateKey) (tls.Certificate, error) {
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(100 * 365 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("punch: certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// peerKey is the key of the certificate a peer showed.
func peerKey(raw [][]byte) (ed25519.PublicKey, error) {
	if len(raw) == 0 {
		return nil, errors.New("punch: the peer showed no certificate")
	}
	cert, err := x509.ParseCertificate(raw[0])
	if err != nil {
		return nil, err
	}
	k, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("punch: the peer's certificate has no ed25519 key")
	}
	return k, nil
}

func (p *Port) serverTLS() *tls.Config {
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
			p.mu.Lock()
			_, expected := p.waiting[string(k)]
			p.mu.Unlock()
			if !expected {
				return errors.New("punch: no punch waits for that key")
			}
			return nil
		},
	}
}

func clientTLS(cert tls.Certificate, peer ed25519.PublicKey) *tls.Config {
	return &tls.Config{
		Certificates:       []tls.Certificate{cert},
		NextProtos:         []string{alpn},
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, //nolint:gosec // G402: the peer's key is checked below instead of a chain
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			k, err := peerKey(raw)
			if err != nil {
				return err
			}
			if !k.Equal(peer) {
				return errors.New("punch: the peer answered under another key")
			}
			return nil
		},
	}
}

// readPackets sorts what arrives outside QUIC: STUN answers and punches.
func (p *Port) readPackets() {
	buf := make([]byte, 1500)
	for {
		n, from, err := p.tr.ReadNonQUICPacket(p.ctx, buf)
		if err != nil {
			return
		}
		addr, err := netip.ParseAddrPort(from.String())
		if err != nil {
			continue
		}
		addr = netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port())
		b := buf[:n]
		if n == punchSize && b[1] == 'P' && b[2] == 'P' {
			p.punched(b[3], Token(b[4:]), addr)
			continue
		}
		select {
		case p.stun <- packet{bytes.Clone(b), addr}:
		default:
		}
	}
}

func punchPacket(kind byte, token Token) []byte {
	b := make([]byte, punchSize)
	b[1], b[2], b[3] = 'P', 'P', kind
	copy(b[4:], token[:])
	return b
}

// punched answers a ping of a punch on its way and passes a pong to it.
func (p *Port) punched(kind byte, token Token, from netip.AddrPort) {
	p.mu.Lock()
	s := p.sessions[token]
	p.mu.Unlock()
	if s == nil {
		return
	}
	switch kind {
	case punchPing:
		_, _ = p.tr.WriteTo(punchPacket(punchPong, token), net.UDPAddrFromAddrPort(from))
		select {
		case s.seen <- from:
		default:
		}
	case punchPong:
		select {
		case s.pong <- from:
		default:
		}
	}
}

// accept hands each QUIC connection to the punch that waits for its key.
func (p *Port) accept() {
	for {
		c, err := p.ln.Accept(p.ctx)
		if err != nil {
			return
		}
		var ch chan *quic.Conn
		if certs := c.ConnectionState().TLS.PeerCertificates; len(certs) > 0 {
			if k, ok := certs[0].PublicKey.(ed25519.PublicKey); ok {
				p.mu.Lock()
				ch = p.waiting[string(k)]
				p.mu.Unlock()
			}
		}
		if ch == nil {
			_ = c.CloseWithError(0, "unexpected")
			continue
		}
		select {
		case ch <- c:
		default:
			_ = c.CloseWithError(0, "already linked")
		}
	}
}

// Connect punches a path to the port of the node holding peer, at the
// candidates it named, and returns a connection over it. Both sides call it
// with the same token at about the same time, one of them with dial set.
func (p *Port) Connect(ctx context.Context, token Token, peer ed25519.PublicKey, candidates []netip.AddrPort, dial bool) (net.Conn, error) {
	s := &session{pong: make(chan netip.AddrPort, 16), seen: make(chan netip.AddrPort, 16)}
	var incoming chan *quic.Conn
	p.mu.Lock()
	p.sessions[token] = s
	if !dial {
		incoming = make(chan *quic.Conn, 1)
		p.waiting[string(peer)] = incoming
	}
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		delete(p.sessions, token)
		if !dial && p.waiting[string(peer)] == incoming {
			delete(p.waiting, string(peer))
		}
		p.mu.Unlock()
	}()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go p.spray(ctx, token, candidates, s.seen, !dial)
	// turn lets one dial run at a time, from the port or a probe, so that
	// both sides end up on the same connection.
	turn := make(chan struct{}, 1)
	var probed chan net.Conn
	if p.hard() {
		probed = make(chan net.Conn)
		go func() {
			select {
			case <-time.After(guessAfter):
				p.probe(ctx, token, peer, candidates, turn, dial, probed)
			case <-ctx.Done():
			}
		}()
	}

	if !dial {
		select {
		case c := <-incoming:
			st, err := c.AcceptStream(ctx)
			if err == nil {
				_, err = io.ReadFull(st, make([]byte, 1))
			}
			if err != nil {
				_ = c.CloseWithError(0, "")
				return nil, err
			}
			return &conn{Stream: st, c: c}, nil
		case c := <-probed:
			return c, nil
		case <-ctx.Done():
			return nil, ErrNoPath
		case <-p.ctx.Done():
			return nil, errClosed
		}
	}
	tried := map[netip.AddrPort]bool{}
	for {
		select {
		case addr := <-s.pong:
			if tried[addr] {
				continue
			}
			tried[addr] = true
			select {
			case turn <- struct{}{}:
			case c := <-probed:
				return c, nil
			case <-ctx.Done():
				return nil, ErrNoPath
			}
			c, err := p.tr.Dial(ctx, net.UDPAddrFromAddrPort(addr), clientTLS(p.cert, peer), quicConfig())
			if err != nil {
				<-turn
				continue
			}
			st, err := c.OpenStreamSync(ctx)
			if err != nil {
				_ = c.CloseWithError(0, "")
				<-turn
				continue
			}
			// The peer sees the stream only once something crosses it.
			if _, err := st.Write([]byte{0}); err != nil {
				_ = c.CloseWithError(0, "")
				<-turn
				continue
			}
			return &conn{Stream: st, c: c}, nil
		case c := <-probed:
			return c, nil
		case <-ctx.Done():
			return nil, ErrNoPath
		case <-p.ctx.Done():
			return nil, errClosed
		}
	}
}

// spray pings every candidate until ctx ends, every address a ping of the
// peer came from, and from guessAfter on the ports around each public
// candidate as well, and if the port is wild, random ports on the peer's
// public addresses. With hold set it pings with primeTTL until answerHold is
// over or the peer's first ping is in.
func (p *Port) spray(ctx context.Context, token Token, candidates []netip.AddrPort, seen <-chan netip.AddrPort, hold bool) {
	ping := punchPacket(punchPing, token)
	send := func(to []netip.AddrPort) {
		if hold {
			p.pingLow(ping, to)
			return
		}
		for _, c := range to {
			_, _ = p.tr.WriteTo(ping, net.UDPAddrFromAddrPort(c))
		}
	}
	targets := slices.DeleteFunc(slices.Clone(candidates), p.own)
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	start := time.Now()
	guessed := false
	wild := p.wild()
	send(targets)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if hold && time.Since(start) >= answerHold {
				hold = false
			}
			if !guessed && time.Since(start) >= guessAfter {
				guessed = true
				targets = append(targets, guesses(candidates)...)
			}
			send(targets)
			if wild && guessed {
				send(randomPorts(candidates, tries))
			}
		case from := <-seen:
			if hold {
				hold = false
				send(targets)
			}
			if !slices.Contains(targets, from) {
				targets = append(targets, from)
				send([]netip.AddrPort{from})
			}
		}
	}
}

// own reports whether addr is the port itself, which the loopback candidate
// of a peer on the same host names when both have the same port number.
func (p *Port) own(addr netip.AddrPort) bool {
	if addr.Port() != p.Addr().Port() {
		return false
	}
	if addr.Addr().IsLoopback() || addr == p.Addr() {
		return true
	}
	return slices.Contains(hostAddrs(addr.Port()), addr)
}

// pingLow sends ping to every target with primeTTL. Where the socket's TTL
// cannot be read, and so not be put back, the pings go out as usual. QUIC
// packets of other links sent in between go out low as well and are lost,
// which QUIC repairs.
func (p *Port) pingLow(ping []byte, targets []netip.AddrPort) {
	p.ttl.Lock()
	defer p.ttl.Unlock()
	c4, c6 := ipv4.NewConn(p.udp), ipv6.NewConn(p.udp)
	ttl, err4 := c4.TTL()
	hops, err6 := c6.HopLimit()
	if err4 == nil {
		err4 = c4.SetTTL(primeTTL)
	}
	if err6 == nil {
		err6 = c6.SetHopLimit(primeTTL)
	}
	for _, c := range targets {
		_, _ = p.tr.WriteTo(ping, net.UDPAddrFromAddrPort(c))
	}
	if err4 == nil {
		_ = c4.SetTTL(ttl)
	}
	if err6 == nil {
		_ = c6.SetHopLimit(hops)
	}
}

// guesses are the ports next to every public IPv4 candidate, where a NAT that
// hands out ports one after the other puts the peer's next mapping.
func guesses(candidates []netip.AddrPort) []netip.AddrPort {
	var out []netip.AddrPort
	for _, c := range candidates {
		ip := c.Addr()
		if !public4(ip) {
			continue
		}
		for d := 1; d <= guessSpread; d++ {
			for _, port := range []int{int(c.Port()) + d, int(c.Port()) - d} {
				if port > 1023 && port < 65536 {
					out = append(out, netip.AddrPortFrom(ip, uint16(port)))
				}
			}
		}
	}
	return out
}

// conn is one QUIC stream as a connection. Closing it closes the whole QUIC
// connection, which carries nothing else, and the probe it runs on, if any.
type conn struct {
	*quic.Stream
	c    *quic.Conn
	done func()
}

func (c *conn) LocalAddr() net.Addr  { return c.c.LocalAddr() }
func (c *conn) RemoteAddr() net.Addr { return c.c.RemoteAddr() }
func (c *conn) Close() error {
	_ = c.Stream.Close()
	err := c.c.CloseWithError(0, "")
	if c.done != nil {
		c.done()
	}
	return err
}
