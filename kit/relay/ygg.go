package relay

// The relay runs one Yggdrasil node for each group that links to it, and the
// members' own nodes link to it over a WebSocket, so they reach each other
// over Yggdrasil without a single open port. A group's node meets only that
// group's members: a link names the group key like a bridge does, and the
// relay takes it only while a member is connected on that key. What crosses a
// link is end-to-end encrypted by Yggdrasil, and the relay counts it against
// the bridge limits.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/junkerderprovinz/parleyport/kit/ygg"
)

// yggPath is where a relay takes links to its Yggdrasil nodes.
const yggPath = "/relay/ygg"

// yggIdle is how long a group's node outlives its last link, so a member that
// reconnects finds the others still in place.
const yggIdle = time.Minute

// maxYggLinksPerKey bounds the links of one group.
const maxYggLinksPerKey = 32

// YggHello is a link's answer to the relay's challenge: the group key, the
// key of the member's node and that key's signature over both and the
// challenge, so nobody links under a node key it does not hold.
type YggHello struct {
	Key  string `json:"key"`
	Node []byte `json:"node"`
	Sig  []byte `json:"sig"`
}

// yggReady is the relay's word that it took the link, with its node's key.
type yggReady struct {
	Node []byte `json:"node"`
}

func yggProofMessage(key string, node, challenge []byte) []byte {
	var b bytes.Buffer
	b.WriteString("parleyport relay yggdrasil link v1\x00")
	b.WriteString(key)
	b.WriteByte(0)
	b.Write(node)
	b.Write(challenge)
	return b.Bytes()
}

// yggHeader marks the answer of a relay with Yggdrasil nodes to a plain GET
// of yggPath. A client asks that way before it opens the socket, since a
// relay that takes every path as its socket would count the socket against
// the client's address.
const yggHeader = "Parleyport-Yggdrasil"

// yggHub is the node of one group and the links it runs.
type yggHub struct {
	node  *ygg.Node
	links int
	idle  *time.Timer
}

type yggHubs struct {
	mu   sync.Mutex
	hubs map[string]*yggHub
}

// yggHubs reports how many groups have a node on the relay.
func (s *Server) yggHubs() int {
	s.ygg.mu.Lock()
	defer s.ygg.mu.Unlock()
	return len(s.ygg.hubs)
}

// joinHub returns the node of key's group, started if it had none, counting
// one more link on it.
func (s *Server) joinHub(key string) (*ygg.Node, error) {
	s.ygg.mu.Lock()
	defer s.ygg.mu.Unlock()
	h := s.ygg.hubs[key]
	if h == nil {
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		node, err := ygg.New(priv)
		if err != nil {
			return nil, err
		}
		h = &yggHub{node: node}
		s.ygg.hubs[key] = h
	}
	if h.links >= maxYggLinksPerKey {
		return nil, errors.New("this group has as many links as the relay takes")
	}
	if h.idle != nil {
		h.idle.Stop()
		h.idle = nil
	}
	h.links++
	return h.node, nil
}

// leaveHub counts a link off key's node and stops the node once it has been
// without links for yggIdle.
func (s *Server) leaveHub(key string) {
	s.ygg.mu.Lock()
	defer s.ygg.mu.Unlock()
	h := s.ygg.hubs[key]
	if h == nil {
		return
	}
	h.links--
	if h.links > 0 {
		return
	}
	h.idle = time.AfterFunc(s.yggIdle, func() {
		s.ygg.mu.Lock()
		defer s.ygg.mu.Unlock()
		if s.ygg.hubs[key] == h && h.links == 0 {
			delete(s.ygg.hubs, key)
			_ = h.node.Close()
		}
	})
}

// Close stops the Yggdrasil node of every group and ends their links. The
// socket and the bridges end with the HTTP server.
func (s *Server) Close() {
	s.ygg.mu.Lock()
	hubs := s.ygg.hubs
	s.ygg.hubs = map[string]*yggHub{}
	s.ygg.mu.Unlock()
	for _, h := range hubs {
		if h.idle != nil {
			h.idle.Stop()
		}
		_ = h.node.Close()
	}
}

// ServeYggdrasil is the endpoint for links to the relay's Yggdrasil nodes, to
// be mounted at /relay/ygg beside the socket.
func (s *Server) ServeYggdrasil(w http.ResponseWriter, r *http.Request) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		w.Header().Set(yggHeader, "1")
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var trusted []netip.Prefix
	if s.TrustedProxies != nil {
		trusted = s.TrustedProxies()
	}
	addr := clientAddr(r, trusted)
	if s.limiter.blocked(addr) {
		http.Error(w, "too many failed handshakes from this address", http.StatusTooManyRequests)
		return
	}
	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{"*"}})
	if err != nil {
		return
	}
	c.SetReadLimit(helloLimit)
	challenge := make([]byte, challengeSize)
	if _, err := rand.Read(challenge); err != nil {
		_ = c.Close(websocket.StatusInternalError, "the relay has no randomness for a challenge")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), writeTimeout)
	err = c.Write(ctx, websocket.MessageBinary, challenge)
	cancel()
	if err != nil {
		_ = c.CloseNow()
		return
	}
	hello, err := readYggHello(r.Context(), c, challenge)
	if err != nil || !s.admits(hello.Key) || !s.members(hello.Key) {
		s.failHandshake(addr)
		_ = c.Close(websocket.StatusPolicyViolation, "a link needs a relay key this relay serves, with a member connected on it, and a node key that signed the challenge")
		return
	}
	s.limiter.succeed(addr)
	if err := s.bridges.enter(hello.Key, s.BridgeLimits); err != nil {
		_ = c.Close(websocket.StatusPolicyViolation, err.Error())
		return
	}
	defer s.leaveBridge(hello.Key)
	node, err := s.joinHub(hello.Key)
	if err != nil {
		_ = c.Close(websocket.StatusTryAgainLater, err.Error())
		return
	}
	defer s.leaveHub(hello.Key)
	ready, _ := json.Marshal(yggReady{Node: node.PublicKey()})
	ctx, cancel = context.WithTimeout(r.Context(), writeTimeout)
	err = c.Write(ctx, websocket.MessageText, ready)
	cancel()
	if err != nil {
		_ = c.CloseNow()
		return
	}
	c.SetReadLimit(bridgeMessage + 1<<10)
	conn := &meteredConn{
		Conn:   websocket.NetConn(r.Context(), c, websocket.MessageBinary),
		server: s,
		key:    hello.Key,
		ctx:    r.Context(),
	}
	if err := node.HandleConn(&splitConn{Conn: conn}, ed25519.PublicKey(hello.Node)); err != nil && conn.err != nil {
		log.Printf("relay: a Yggdrasil link of %s ended: %v", who(hello.Key, "ygg"), conn.err)
		_ = c.Close(websocket.StatusPolicyViolation, conn.err.Error())
	}
}

func readYggHello(ctx context.Context, c *websocket.Conn, challenge []byte) (YggHello, error) {
	ctx, cancel := context.WithTimeout(ctx, helloTimeout)
	defer cancel()
	typ, frame, err := c.Read(ctx)
	if err != nil {
		return YggHello{}, err
	}
	var h YggHello
	if typ != websocket.MessageText || json.Unmarshal(frame, &h) != nil ||
		len(strings.TrimSpace(h.Key)) < minKeyLength || len(h.Node) != ed25519.PublicKeySize ||
		!ed25519.Verify(h.Node, yggProofMessage(h.Key, h.Node, challenge), h.Sig) {
		return YggHello{}, errors.New("not a link hello")
	}
	return h, nil
}

// meteredConn counts what a member sends over its link against the bridge
// limits of its group, and remembers the limit that ended it.
type meteredConn struct {
	net.Conn
	server *Server
	key    string
	ctx    context.Context
	err    error
}

func (c *meteredConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		limiter, lerr := c.server.bridges.carry(c.key, n, c.server.BridgeLimits)
		if lerr != nil {
			c.err = lerr
			_ = c.Close()
			return n, lerr
		}
		c.server.tellUsage(c.key, false)
		if limiter != nil {
			if werr := limiter.WaitN(c.ctx, n); werr != nil {
				return n, werr
			}
		}
	}
	return n, err
}

// askYggdrasil reports ErrNoYggdrasil unless the relay at target answers a
// plain GET as one with Yggdrasil nodes.
func (c *Client) askYggdrasil(ctx context.Context, target string) error {
	u := "http" + strings.TrimPrefix(target, "ws")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.web.Do(req)
	if err != nil {
		return fmt.Errorf("relay: ask for Yggdrasil nodes: %w", err)
	}
	_ = resp.Body.Close()
	if resp.Header.Get(yggHeader) == "" {
		return ErrNoYggdrasil
	}
	return nil
}

// yggURL is the link endpoint beside the socket at connect.
func yggURL(connect string) string {
	return strings.TrimSuffix(connect, "/connect") + "/ygg"
}

// ErrNoYggdrasil is the error for a link to a relay that has no Yggdrasil
// nodes, an older one.
var ErrNoYggdrasil = errors.New("relay: the relay runs no Yggdrasil nodes")

// Yggdrasil links the node holding key to the relay's node for this client's
// group. It returns the connection to hand the node, with the relay node's
// key, or ErrNoYggdrasil from a relay too old for links.
func (c *Client) Yggdrasil(ctx context.Context, key ed25519.PrivateKey) (net.Conn, ed25519.PublicKey, error) {
	target := yggURL(c.url)
	if err := c.askYggdrasil(ctx, target); err != nil {
		return nil, nil, err
	}
	conn, _, err := Dial(ctx, target, c.dialOptions())
	if err != nil {
		return nil, nil, fmt.Errorf("relay: open a Yggdrasil link: %w", err)
	}
	fail := func(err error) (net.Conn, ed25519.PublicKey, error) {
		_ = conn.CloseNow()
		return nil, nil, fmt.Errorf("relay: open a Yggdrasil link: %w", err)
	}
	conn.SetReadLimit(helloLimit)
	typ, challenge, err := conn.Read(ctx)
	if err != nil {
		return fail(err)
	}
	if typ != websocket.MessageBinary || len(challenge) != challengeSize {
		// A relay that takes every path as its socket greets with its own
		// challenge, and a hello it cannot read would count against this
		// address.
		_ = conn.Close(websocket.StatusNormalClosure, "")
		return nil, nil, ErrNoYggdrasil
	}
	pub := key.Public().(ed25519.PublicKey)
	hello, _ := json.Marshal(YggHello{Key: c.key, Node: pub, Sig: ed25519.Sign(key, yggProofMessage(c.key, pub, challenge))})
	if err := conn.Write(ctx, websocket.MessageText, hello); err != nil {
		return fail(err)
	}
	typ, msg, err := conn.Read(ctx)
	if err != nil {
		return fail(err)
	}
	var ready yggReady
	if typ != websocket.MessageText || json.Unmarshal(msg, &ready) != nil || len(ready.Node) != ed25519.PublicKeySize {
		return fail(errors.New("the relay did not take the link"))
	}
	conn.SetReadLimit(bridgeMessage + 1<<10)
	nc := websocket.NetConn(context.Background(), conn, websocket.MessageBinary)
	return &splitConn{Conn: nc}, ed25519.PublicKey(ready.Node), nil
}
