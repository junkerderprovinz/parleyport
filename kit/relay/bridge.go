package relay

// A bridge joins two WebSocket connections of one group so the members can
// run their direct protocol through the relay when neither reaches the other:
// a stream, an upload, anything too large for a frame. What crosses it is
// sealed and signed end to end like any direct call, so the relay only counts
// bytes. Both ends name the group key and a random token that the caller sent
// the other member inside a sealed call; the relay joins the two that match.

import (
	"cmp"
	"context"
	"crypto/sha256"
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
	"golang.org/x/time/rate"
)

// bridgePath is where a relay takes bridges, beside connectPath.
const bridgePath = "/relay/bridge"

// bridgeWait bounds how long one end waits for the other.
const bridgeWait = 30 * time.Second

// bridgeIdle ends a bridge nothing crossed for that long, so an idle one does
// not hold a place that the caps count.
const bridgeIdle = 2 * time.Minute

// bridgeMessage is the most one message on a bridge carries. A member splits
// what it writes to fit, so the relay never holds more than this per message.
const bridgeMessage = 256 << 10

const (
	// maxBridges bounds the bridges open or waiting on the whole relay, and
	// maxBridgesPerKey those of one group.
	maxBridges       = 256
	maxBridgesPerKey = 8
)

// usageEvery is how often the members of a key hear what its bridges carried
// while they carry. A bridge that ends tells them at once.
const usageEvery = 10 * time.Second

// bridgeReady is the text message the relay sends both ends once they are
// joined. Everything after it is the members' own.
const bridgeReady = "bridged"

// BridgeHello is the first message on a bridge: the group key, the token the
// two ends share and which end this is.
type BridgeHello struct {
	Key   string `json:"key"`
	Token []byte `json:"token"`
	Serve bool   `json:"serve,omitempty"`
}

// BridgeLimits caps what bridges may carry, so a relay open to anyone keeps
// its traffic bill in bounds. A zero field sets no limit, which suits a relay
// that serves its owner's groups only.
type BridgeLimits struct {
	// Rate is the bytes per second one group's bridges carry together.
	Rate int64
	// Daily is the bytes one group's bridges carry per UTC day.
	Daily int64
	// Monthly is the bytes every bridge carries together per UTC month.
	Monthly int64
}

// bridges is the relay's side of every bridge: the ends waiting for their
// other half and what each group has carried.
type bridges struct {
	mu      sync.Mutex
	waiting map[[32]byte]*bridgeEnd
	open    int
	// ends are the ends open or waiting, each with its key.
	ends    map[*websocket.Conn]string
	perKey  map[string]int
	day     string
	used    map[string]*keyUse
	month   string
	monthly int64
}

type bridgeEnd struct {
	c     *websocket.Conn
	serve bool
	other chan *websocket.Conn
}

type keyUse struct {
	bytes int64
	rate  *rate.Limiter
	// told is what the members last heard of bytes, and toldAt when.
	told   int64
	toldAt time.Time
}

func newBridges() *bridges {
	return &bridges{waiting: map[[32]byte]*bridgeEnd{}, ends: map[*websocket.Conn]string{}, perKey: map[string]int{}, used: map[string]*keyUse{}}
}

var errBridgeLimit = errors.New("this relay carries no more for this group today, or for anyone this month")

// roll starts a new day or month when the clock has moved past the last.
func (b *bridges) roll(now time.Time) {
	if day := now.UTC().Format(time.DateOnly); day != b.day {
		b.day, b.used = day, map[string]*keyUse{}
	}
	if month := now.UTC().Format("2006-01"); month != b.month {
		b.month, b.monthly = month, 0
	}
}

func (b *bridges) useOf(key string, l BridgeLimits) *keyUse {
	u := b.used[key]
	if u == nil {
		u = &keyUse{}
		if l.Rate > 0 {
			u.rate = rate.NewLimiter(rate.Limit(l.Rate), int(max(l.Rate, bridgeMessage)))
		}
		b.used[key] = u
	}
	return u
}

// spentLocked reports whether key has used up what it may carry.
func (b *bridges) spentLocked(key string, l BridgeLimits) bool {
	return l.Daily > 0 && b.useOf(key, l).bytes >= l.Daily || l.Monthly > 0 && b.monthly >= l.Monthly
}

// enter counts c as one more bridge end on key, if the limits leave room.
func (b *bridges) enter(c *websocket.Conn, key string, l BridgeLimits) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll(time.Now())
	switch {
	case b.spentLocked(key, l):
		return errBridgeLimit
	case b.open >= maxBridges:
		return errors.New("this relay has as many bridges open as it takes")
	case b.perKey[key] >= maxBridgesPerKey:
		return errors.New("this group has as many bridges open as a group may")
	}
	b.open++
	b.ends[c] = key
	b.perKey[key]++
	return nil
}

func (b *bridges) leave(c *websocket.Conn, key string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.open--
	delete(b.ends, c)
	if b.perKey[key]--; b.perKey[key] <= 0 {
		delete(b.perKey, key)
	}
}

// refused lists the ends whose key admits turns away.
func (b *bridges) refused(admits func(key string) bool) []*websocket.Conn {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []*websocket.Conn
	for c, key := range b.ends {
		if !admits(key) {
			out = append(out, c)
		}
	}
	return out
}

// carry books n bytes for key and returns what to wait on first, or an error
// once they would go past a limit. A limit that turned bytes away counts as
// reached, so the next bridge is refused as it opens, where both ends read
// why, instead of failing on its first large piece with room left for small
// ones.
func (b *bridges) carry(key string, n int, l BridgeLimits) (*rate.Limiter, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll(time.Now())
	u := b.useOf(key, l)
	if l.Daily > 0 && u.bytes+int64(n) > l.Daily {
		u.bytes = l.Daily
		return nil, errBridgeLimit
	}
	if l.Monthly > 0 && b.monthly+int64(n) > l.Monthly {
		b.monthly = l.Monthly
		return nil, errBridgeLimit
	}
	u.bytes += int64(n)
	b.monthly += int64(n)
	return u.rate, nil
}

// today is what key's bridges carried today and the daily limit, 0 for none.
func (b *bridges) today(key string, l BridgeLimits) Usage {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.roll(time.Now())
	use := Usage{Day: b.day, Daily: l.Daily}
	if u := b.used[key]; u != nil {
		use.Used = u.bytes
	}
	return use
}

// unheard is the day's use of key when its members have not heard it yet,
// once every has passed since they last did or at once when settled.
func (b *bridges) unheard(key string, l BridgeLimits, every time.Duration, settled bool) (Usage, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	b.roll(now)
	u := b.useOf(key, l)
	if u.bytes == u.told || !settled && now.Sub(u.toldAt) < every {
		return Usage{}, false
	}
	u.told, u.toldAt = u.bytes, now
	return Usage{Day: b.day, Used: u.bytes, Daily: l.Daily}, true
}

// meet joins end to its other half under id, or leaves it waiting there.
func (b *bridges) meet(id [32]byte, end *bridgeEnd) *bridgeEnd {
	b.mu.Lock()
	defer b.mu.Unlock()
	if w := b.waiting[id]; w != nil && w.serve != end.serve {
		delete(b.waiting, id)
		return w
	}
	if b.waiting[id] == nil {
		b.waiting[id] = end
	}
	return nil
}

// forget takes end off the waiting list unless it was met meanwhile.
func (b *bridges) forget(id [32]byte, end *bridgeEnd) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.waiting[id] == end {
		delete(b.waiting, id)
		return true
	}
	return false
}

// tellUsage sends the members on key what its bridges carried today, if they
// have not heard it yet. A member whose queue is full misses it and hears the
// next.
func (s *Server) tellUsage(key string, settled bool) {
	use, ok := s.bridges.unheard(key, s.BridgeLimits, s.usageEvery, settled)
	if !ok {
		return
	}
	frame := frameOf(TypeUsage, use)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, cl := range s.keys[key] {
		select {
		case cl.send <- frame:
		default:
		}
	}
}

// enterBridge counts c as one more bridge end on key. A key given up since the
// caller looked is either turned away here or found by Revoke.
func (s *Server) enterBridge(c *websocket.Conn, key string) error {
	if err := s.bridges.enter(c, key, s.BridgeLimits); err != nil {
		return err
	}
	if !s.admits(key) {
		s.leaveBridge(c, key)
		return errNotServed
	}
	return nil
}

// leaveBridge counts c, a bridge end of key, off and tells the members what
// the bridge carried.
func (s *Server) leaveBridge(c *websocket.Conn, key string) {
	s.bridges.leave(c, key)
	s.tellUsage(key, true)
}

// members reports whether anyone is connected on key, which is what makes it
// a group rather than a string somebody made up for free traffic.
func (s *Server) members(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.keys[key]) > 0
}

// ServeBridge is the bridge endpoint, to be mounted at /relay/bridge beside
// the socket.
func (s *Server) ServeBridge(w http.ResponseWriter, r *http.Request) {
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
	hello, err := readBridgeHello(r.Context(), c)
	if err != nil || !s.admits(hello.Key) || !s.members(hello.Key) {
		s.failHandshake(addr)
		_ = c.Close(websocket.StatusPolicyViolation, "a bridge needs a relay key this relay serves, with a member connected on it, and a token of 32 bytes")
		return
	}
	s.limiter.succeed(addr)
	if err := s.enterBridge(c, hello.Key); err != nil {
		_ = c.Close(websocket.StatusPolicyViolation, err.Error())
		return
	}
	defer s.leaveBridge(c, hello.Key)
	c.SetReadLimit(bridgeMessage + 1<<10)

	id := sha256.Sum256(append([]byte(hello.Key+"\x00"), hello.Token...))
	end := &bridgeEnd{c: c, serve: hello.Serve, other: make(chan *websocket.Conn, 1)}
	var other *websocket.Conn
	if w := s.bridges.meet(id, end); w != nil {
		other = w.c
		ctx, cancel := context.WithTimeout(r.Context(), writeTimeout)
		err := errors.Join(other.Write(ctx, websocket.MessageText, []byte(bridgeReady)),
			c.Write(ctx, websocket.MessageText, []byte(bridgeReady)))
		cancel()
		w.other <- c
		if err != nil {
			_ = c.CloseNow()
			_ = other.CloseNow()
			return
		}
	} else {
		timer := time.NewTimer(s.bridgeWait)
		defer timer.Stop()
		select {
		case other = <-end.other:
		case <-timer.C:
		case <-r.Context().Done():
		}
		if other == nil && s.bridges.forget(id, end) {
			_ = c.Close(websocket.StatusTryAgainLater, "the other end of the bridge never came")
			return
		}
		if other == nil {
			other = <-end.other
		}
	}
	s.pump(r.Context(), hello.Key, c, other)
}

// pump carries what arrives on from to to, until either side ends or a limit
// is reached, and then closes both.
func (s *Server) pump(ctx context.Context, key string, from, to *websocket.Conn) {
	defer func() {
		_ = from.CloseNow()
		_ = to.CloseNow()
	}()
	for {
		rctx, cancel := context.WithTimeout(ctx, s.bridgeIdle)
		typ, data, err := from.Read(rctx)
		cancel()
		if err != nil {
			return
		}
		limiter, err := s.bridges.carry(key, len(data), s.BridgeLimits)
		if err != nil {
			log.Printf("relay: a bridge of %s ended: %v", who(key, "bridge"), err)
			_ = to.Close(websocket.StatusPolicyViolation, err.Error())
			_ = from.Close(websocket.StatusPolicyViolation, err.Error())
			return
		}
		s.tellUsage(key, false)
		if limiter != nil {
			if err := limiter.WaitN(ctx, len(data)); err != nil {
				return
			}
		}
		wctx, cancel := context.WithTimeout(ctx, s.bridgeWait)
		err = to.Write(wctx, typ, data)
		cancel()
		if err != nil {
			return
		}
	}
}

func readBridgeHello(ctx context.Context, c *websocket.Conn) (BridgeHello, error) {
	ctx, cancel := context.WithTimeout(ctx, helloTimeout)
	defer cancel()
	typ, frame, err := c.Read(ctx)
	if err != nil {
		return BridgeHello{}, err
	}
	var h BridgeHello
	if typ != websocket.MessageText || json.Unmarshal(frame, &h) != nil ||
		len(strings.TrimSpace(h.Key)) < minKeyLength || len(h.Token) != 32 {
		return BridgeHello{}, errors.New("not a bridge hello")
	}
	return h, nil
}

// bridgeURL is the bridge beside the socket at connect.
func bridgeURL(connect string) string {
	return strings.TrimSuffix(connect, "/connect") + "/bridge"
}

// Bridge opens one end of a bridge to the member that holds token, through
// the relay this client uses: the serving end for the member that answers,
// the other for the one that calls. It returns once the relay joined both
// ends, or fails when the other never comes, the relay refuses the bridge or
// predates bridges. What crosses it is not sealed by the bridge.
func (c *Client) Bridge(ctx context.Context, token []byte, serve bool) (net.Conn, error) {
	conn, _, err := Dial(ctx, bridgeURL(c.url), c.dialOptions())
	if err != nil {
		return nil, fmt.Errorf("relay: open a bridge: %w", err)
	}
	hello, _ := json.Marshal(BridgeHello{Key: c.key, Token: token, Serve: serve})
	if err := conn.Write(ctx, websocket.MessageText, hello); err != nil {
		_ = conn.CloseNow()
		return nil, fmt.Errorf("relay: open a bridge: %w", err)
	}
	conn.SetReadLimit(bridgeMessage + 1<<10)
	typ, msg, err := conn.Read(ctx)
	if err != nil || typ != websocket.MessageText || string(msg) != bridgeReady {
		_ = conn.CloseNow()
		return nil, fmt.Errorf("relay: the bridge was not joined: %w", cmp.Or(err, errors.New("it sent something else first")))
	}
	return &splitConn{Conn: websocket.NetConn(context.Background(), conn, websocket.MessageBinary)}, nil
}

// splitConn writes in messages no larger than the relay takes.
type splitConn struct{ net.Conn }

func (c *splitConn) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n, err := c.Conn.Write(p[:min(len(p), bridgeMessage)])
		written += n
		if err != nil {
			return written, err
		}
		p = p[n:]
	}
	return written, nil
}
