package relay

// The relay server. Possession of the group key is the whole authorization
// model: the relay has no accounts and no database, it only groups connections
// that present the same string, and its state rebuilds itself as members
// reconnect after a restart. Since any invented key gets in, every limit here
// (queue depth, connection counts, calls in flight, key length) caps what one
// connection can cost the relay or its siblings. They are a floor, not a
// complete defence.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// queueDepth is how many frames may sit unwritten for one connection. Relay
// traffic is request/response, so this only has to absorb a burst of answers
// while one connection briefly stalls.
const queueDepth = 64

// refusedDepth is how many refusals may sit unwritten for one connection.
const refusedDepth = 16

// helloLimit caps what a connection may send before its hello is checked. A
// hello is a key, an instance id, a short sealed identity and at most a proof
// of the id, so a larger first frame only costs the relay memory on behalf of
// nobody.
const helloLimit = 4 << 10

// pendingTTL bounds how long the relay remembers an unanswered request, so a
// target that accepts a request and dies does not grow the table forever. The
// requester has its own timeout.
const pendingTTL = 2 * time.Minute

// maxPendingPerSender caps how many of one connection's proxy-requests may be
// unanswered at once. Without it a sender could fill its target's queue until
// enqueue evicts the target, punishing the side being flooded. A normal
// instance issuing a page's worth of concurrent calls never comes close.
const maxPendingPerSender = 32

// maxTotalClients bounds every key combined, so inventing many keys does not
// get around the per-key cap.
const maxTotalClients = 2048

// Conn is the part of *websocket.Conn the registry uses. It is an interface so
// the registry can be tested without real sockets; the dynamic type has to be
// comparable, since connections are map keys.
type Conn interface {
	Writer(ctx context.Context, typ websocket.MessageType) (io.WriteCloser, error)
	CloseNow() error
}

// client is one connection plus the queue its writer goroutine drains.
type client struct {
	conn     Conn
	key      string
	announce Announce
	// proven says the hello proved the key announce.InstanceID is made from.
	proven bool
	// only is the one id this connection may see and reach, "" for any (see
	// Server.Confine).
	only string
	send chan []byte
	// refused carries the relay's own refusals of this connection's requests.
	// They wait for room here instead of taking the queue that the answers to
	// its open requests need.
	refused chan []byte
	// quit is closed once, by stop, to end the writer goroutine. send is never
	// closed: frames are pushed into it without the server lock, so closing it
	// would race a live send.
	quit chan struct{}
	once sync.Once
}

// stop ends the writer goroutine, which also closes the socket. A failed
// write, a dropped queue and a Leave can all reach it for the same client.
func (cl *client) stop() { cl.once.Do(func() { close(cl.quit) }) }

// pending is one proxy-request in flight. routeResponse checks an answer's
// sender against target, so a connection that guesses a live request ID
// cannot forge an answer.
type pending struct {
	from    Conn
	target  Conn
	expires time.Time
}

// pendingFailure is a request whose target left before answering, with the
// connection still waiting on it, so the caller can be told at once instead of
// timing out.
type pendingFailure struct {
	requestID string
	from      Conn
}

// Server is the relay: the key-grouped connection registry plus the WebSocket
// endpoint that fills it. pending is grouped by key because a request only
// ever runs between two connections on the same key, so one busy key does not
// make every other key's lookups and sweeps slower.
type Server struct {
	mu      sync.Mutex
	clients map[Conn]*client
	keys    map[string]map[Conn]*client
	pending map[string]map[string]pending // relay key -> request id -> pending

	// Admit decides whether a key may connect at all. nil admits every key,
	// which suits the standalone relay. An instance serving a relay from
	// inside itself sets it so only its own key gets in, rather than becoming
	// a rendezvous for anyone who finds the address. It is a function because
	// the switch and the key can change while the process runs.
	Admit func(key string) bool

	// Confine names, for a key the server admits on behalf of one instance
	// alone, that instance's id: a connection on such a key sees and reaches
	// that instance and nobody else, so whoever holds the key cannot use the
	// relay to meet others who do. "" leaves a key open, and so does a nil
	// Confine. It is read as each connection joins, and connections that
	// joined the key under an answer that no longer holds are dropped then.
	Confine func(key string) string

	// Names gives, for the request a connection arrives with, the host names
	// (RelayHost) this relay goes by, one of which a hello's proof has to name.
	// It gets the request so a relay that knows its names only by rule can
	// judge the Host header. nil takes the Host header as it is, which
	// whoever opens the connection writes, so only a relay that sets Names
	// keeps another relay from passing its challenge on to a member.
	Names func(r *http.Request) []string

	// TrustedProxies lists the reverse proxies whose X-Forwarded-For names
	// the caller for the handshake throttle. nil trusts none. A function for
	// the same reason as Admit.
	TrustedProxies func() []netip.Prefix

	// BridgeLimits caps what the bridges carry. Set it before the server is
	// mounted.
	BridgeLimits BridgeLimits

	// limiter backs off addresses that keep failing the handshake.
	limiter *limiter
	bridges *bridges
	ygg     yggHubs

	bridgeWait, bridgeIdle, yggIdle, usageEvery time.Duration
}

// New returns an empty relay that admits every key. Set Admit to narrow it.
func New() *Server {
	return &Server{
		clients: map[Conn]*client{},
		keys:    map[string]map[Conn]*client{},
		pending: map[string]map[string]pending{},
		limiter: newLimiter(),
		bridges: newBridges(),
		ygg:     yggHubs{hubs: map[string]*yggHub{}},

		bridgeWait: bridgeWait,
		bridgeIdle: bridgeIdle,
		yggIdle:    yggIdle,
		usageEvery: usageEvery,
	}
}

// failHandshake counts a failed handshake against addr and logs a block it
// starts, without the address, so an owner can tell a refused client from a
// relay that is down.
func (s *Server) failHandshake(addr string) {
	if d := s.limiter.fail(addr); d > 0 {
		log.Printf("relay: an address that keeps failing the handshake is refused for %s", d)
	}
}

// who names a connection in the log: its key by the start of the key's hash,
// which tells two groups apart without writing down their credential, and the
// id it announced, cut short because the client chooses it freely.
func who(key, id string) string {
	sum := sha256.Sum256([]byte(key))
	return fmt.Sprintf("key %x instance %.16q", sum[:4], id)
}

// admits reports whether key may connect. Admit is read without the lock
// because it is set once before the server is mounted, to a closure that
// reads live configuration itself.
func (s *Server) admits(key string) bool {
	return s.Admit == nil || s.Admit(key)
}

// confined is the id connections on key are kept to, "" for none.
func (s *Server) confined(key string) string {
	if s.Confine == nil {
		return ""
	}
	return s.Confine(key)
}

// sees reports whether cl may learn of other and call it: always on an open
// key, and on a confined one only between the instance it is kept to and the
// rest.
func (cl *client) sees(other *client) bool {
	return cl.only == "" || cl.announce.InstanceID == cl.only || other.announce.InstanceID == cl.only
}

// meets reports whether cl and other may learn of and call each other. It
// asks both sides, since a connection that joined before its key was confined
// sees everybody and must still not reach a device kept away from it.
func (cl *client) meets(other *client) bool {
	return cl.sees(other) && other.sees(cl)
}

// names is what a hello's proof on r may name as its relay.
func (s *Server) names(r *http.Request) []string {
	if s.Names == nil {
		return []string{RelayHost(r.Host)}
	}
	return s.Names(r)
}

// Len reports how many connections are registered across every key.
func (s *Server) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.clients)
}

// Revoke closes every connection and every bridge that Admit would turn away
// if it connected again. An instance serving a relay calls it when its group
// or its switch changes, since Admit is only asked on connect.
func (s *Server) Revoke() {
	s.mu.Lock()
	var gone []Conn
	for c, cl := range s.clients {
		if !s.admits(cl.key) {
			gone = append(gone, c)
		}
	}
	s.mu.Unlock()
	for _, c := range gone {
		s.leave(c, "this relay no longer serves its key")
	}
	for _, c := range s.bridges.refused(s.admits) {
		_ = c.CloseNow()
	}
}

// Join registers a connection under its relay key and introduces it to the
// group both ways: siblings learn about the newcomer, and the newcomer learns
// about every sibling already there.
//
// A connection announcing an id already on this key replaces the old one: an
// instance whose socket died without a close frame reconnects while the relay
// still holds the dead socket. Anybody could announce the same id to take the
// instance's calls, so an id whose holder proved the key behind it is taken
// only by a connection that proves it too. A holder that proved nothing, as a
// client without member keys never does, is replaced by whoever announces its
// id, since such a client has nothing else to reclaim its place with. The
// replaced connection gets no offline presence, since the announce says the
// instance is back, but calls still waiting on it fail at once.
//
// Connections on the key that joined while Confine answered otherwise for it
// are dropped, so a device that was on a group's key before a reset kept the
// key to one instance cannot reach the devices that join it afterwards.
//
// Join returns why the connection was not admitted, nil when it was; on an
// error the caller closes it.
func (s *Server) Join(key string, c Conn, a Announce, proven bool) error {
	cl := &client{
		conn:     c,
		key:      key,
		announce: a,
		proven:   proven,
		only:     s.confined(key),
		send:     make(chan []byte, queueDepth),
		refused:  make(chan []byte, refusedDepth),
		quit:     make(chan struct{}),
	}
	use := s.bridges.today(key, s.BridgeLimits)

	s.mu.Lock()
	if _, ok := s.clients[c]; ok {
		s.mu.Unlock()
		return errJoinedTwice
	}
	// Under the lock Revoke scans the registry with, so a key given up since
	// the caller looked is either turned away here or found by Revoke.
	if !s.admits(key) {
		s.mu.Unlock()
		return errNotServed
	}
	group := s.keys[key]
	var replaced *client
	var stale []Conn
	siblings := make([]*client, 0, len(group))
	for _, other := range group {
		switch {
		case other.announce.InstanceID == a.InstanceID:
			replaced = other
		case other.only != cl.only:
			// It joined while the key was kept otherwise, such as before a
			// reset confined it, and would keep what it could reach then. It
			// reconnects and joins under what holds now.
			stale = append(stale, other.conn)
		case cl.meets(other):
			siblings = append(siblings, other)
		}
	}
	switch {
	case cl.only != "" && a.InstanceID == cl.only && !proven:
		// Whoever announces the id a confined key is kept to sees and reaches
		// everybody on it, so that takes the instance's own key.
		s.mu.Unlock()
		return errConfinedID
	case replaced != nil && replaced.proven && !proven:
		s.mu.Unlock()
		return errIDTaken
	case replaced == nil && (len(s.clients) >= maxTotalClients || len(group) >= maxClientsPerKey):
		s.mu.Unlock()
		return errGroupFull
	}
	var full []*client
	if replaced != nil {
		_, failures := s.removeLocked(replaced.conn)
		full = s.failPendingLocked(full, failures, "the instance that would have answered this reconnected before it replied; retry")
	}
	// Looked up again because removing the only connection on the key drops
	// its group, and a newcomer added to that map would be invisible.
	if group = s.keys[key]; group == nil {
		group = map[Conn]*client{}
		s.keys[key] = group
	}
	s.clients[c] = cl
	group[c] = cl
	for _, sib := range siblings {
		full = offer(full, cl, frameOf(TypeAnnounce, sib.announce))
	}
	arrival := frameOf(TypeAnnounce, a)
	for _, sib := range siblings {
		full = offer(full, sib, arrival)
	}
	if use.Daily > 0 || use.Used > 0 {
		full = offer(full, cl, frameOf(TypeUsage, use))
	}
	s.mu.Unlock()

	if replaced != nil {
		log.Printf("relay: %s closed: replaced by a newer connection with the same id", who(key, a.InstanceID))
		replaced.stop()
	}
	for _, gone := range stale {
		s.leave(gone, "its key is kept to another instance than when it joined")
	}
	go s.writeLoop(cl)
	s.dropFull(full)
	return nil
}

// The reasons Join turns a connection away, which the close frame carries.
var (
	errJoinedTwice = errors.New("this connection has already joined")
	errNotServed   = errors.New("this relay does not serve that relay key")
	errHungUp      = errors.New("the client hung up")
	errGroupFull   = errors.New("too many instances are already connected with this relay key")
	errIDTaken     = errors.New("another connection holds this id; only one that proves the key behind it takes its place")
	errConfinedID  = errors.New("this relay key is kept to one instance, and only a connection that proves its key announces its id")
)

// Leave unregisters a connection, stops its writer (which closes the socket),
// tells its siblings it went offline and fails any request still waiting on
// it. It is safe for a connection that never joined and safe to call twice, so
// callers can defer it.
func (s *Server) Leave(c Conn) { s.leave(c, "it left") }

// leave is Leave with the reason the log gives for the first call.
func (s *Server) leave(c Conn, why string) {
	s.mu.Lock()
	cl, failures := s.removeLocked(c)
	if cl == nil {
		s.mu.Unlock()
		return
	}
	full := s.failPendingLocked(nil, failures, "the instance that would have answered this disconnected before it replied")
	gone := frameOf(TypePresence, Presence{InstanceID: cl.announce.InstanceID})
	for _, sib := range s.keys[cl.key] {
		if sib.meets(cl) {
			full = offer(full, sib, gone)
		}
	}
	s.mu.Unlock()
	log.Printf("relay: %s closed: %s", who(cl.key, cl.announce.InstanceID), why)
	cl.stop()
	s.dropFull(full)
}

// Route handles one frame a client sent up its socket. Only the proxy frames
// mean anything inbound; hello is consumed before the read loop starts.
// Anything unparseable or unknown is ignored rather than closing the
// connection, so a newer client using a frame type this build lacks stays
// connected.
func (s *Server) Route(c Conn, frame []byte) {
	env, err := Decode(frame)
	if err != nil {
		return
	}
	switch env.Type {
	case TypeProxyRequest:
		var req ProxyRequest
		if env.intoStrict(&req) != nil || req.RequestID == "" || req.Target == "" {
			return
		}
		s.routeRequest(c, req)
	case TypeProxyResponse:
		var resp ProxyResponse
		if env.Into(&resp) != nil || resp.RequestID == "" {
			return
		}
		s.routeResponse(c, resp, frame)
	}
}

// routeRequest forwards a call to the sibling it names, encoded afresh from
// what was decoded with the sender's own id in Sender, so nothing the sender
// put in the frame can stand in for it. An unknown target, or a sender
// already at maxPendingPerSender, gets an immediate error response instead of
// a timeout, and the refused frame never reaches the target's queue.
func (s *Server) routeRequest(c Conn, req ProxyRequest) {
	s.mu.Lock()
	cl := s.clients[c]
	if cl == nil {
		s.mu.Unlock()
		return
	}
	var target *client
	for _, sib := range s.keys[cl.key] {
		if sib.conn != c && sib.announce.InstanceID == req.Target && cl.meets(sib) {
			target = sib
			break
		}
	}
	keyPending := s.pending[cl.key]
	if keyPending == nil {
		keyPending = map[string]pending{}
		s.pending[cl.key] = keyPending
	}
	sweepPendingLocked(keyPending)

	// A refusal carries Error and no sealed blob: the relay holds no part of
	// the frame key, so it cannot author an answer.
	var refusal *ProxyResponse
	switch {
	case target == nil:
		refusal = &ProxyResponse{
			RequestID: req.RequestID,
			Error:     notConnected(req.Target),
		}
	case inFlightFromLocked(keyPending, c) >= maxPendingPerSender:
		refusal = &ProxyResponse{
			RequestID: req.RequestID,
			Error:     "too many requests from this instance are still waiting on an answer",
		}
	default:
		keyPending[req.RequestID] = pending{from: c, target: target.conn, expires: time.Now().Add(pendingTTL)}
	}
	s.mu.Unlock()

	if refusal != nil {
		// Route runs on the sender's own read loop, so waiting for room only
		// slows that sender down. Dropping it would punish a burst the relay
		// answered itself.
		select {
		case cl.refused <- frameOf(TypeProxyResponse, *refusal):
		case <-cl.quit:
		}
		return
	}
	req.Sender = cl.announce.InstanceID
	s.enqueue(target, frameOf(TypeProxyRequest, req))
}

// routeResponse sends an answer back to whoever asked, using the relay's own
// record of the request rather than trusting the responder. The frame is
// dropped unless it arrived on the connection the request was routed to, so a
// connection that learns a live request ID, even on another key, cannot forge
// the answer. An answer in parts keeps the call open until its last part, and
// every part gives it pendingTTL again.
func (s *Server) routeResponse(c Conn, resp ProxyResponse, frame []byte) {
	s.mu.Lock()
	cl := s.clients[c]
	if cl == nil {
		s.mu.Unlock()
		return
	}
	keyPending := s.pending[cl.key]
	p, ok := keyPending[resp.RequestID]
	if !ok || p.target != c {
		s.mu.Unlock()
		return
	}
	if resp.last() {
		delete(keyPending, resp.RequestID)
	} else {
		p.expires = time.Now().Add(pendingTTL)
		keyPending[resp.RequestID] = p
	}
	from := s.clients[p.from]
	s.mu.Unlock()
	if from == nil {
		return
	}
	s.enqueue(from, frame)
}

// removeLocked unregisters a connection and returns its client entry, or nil,
// plus the requests its departure orphaned. Requests it sent are forgotten;
// requests it was the target of are returned so the caller can fail them once
// the lock is released. The caller holds mu.
func (s *Server) removeLocked(c Conn) (*client, []pendingFailure) {
	cl := s.clients[c]
	if cl == nil {
		return nil, nil
	}
	delete(s.clients, c)
	group := s.keys[cl.key]
	delete(group, c)
	// Otherwise a long-running relay keeps an empty map for every key it has
	// ever seen.
	if len(group) == 0 {
		delete(s.keys, cl.key)
	}
	keyPending := s.pending[cl.key]
	var failures []pendingFailure
	for id, p := range keyPending {
		switch c {
		case p.from:
			delete(keyPending, id)
		case p.target:
			delete(keyPending, id)
			failures = append(failures, pendingFailure{requestID: id, from: p.from})
		}
	}
	if len(keyPending) == 0 {
		delete(s.pending, cl.key)
	}
	return cl, failures
}

// failPendingLocked answers each orphaned request with an error response to
// the connection that asked, ahead of the announce or presence that follows,
// and adds the connections without room for it to full. The caller holds mu.
func (s *Server) failPendingLocked(full []*client, failures []pendingFailure, reason string) []*client {
	for _, f := range failures {
		if from := s.clients[f.from]; from != nil {
			full = offer(full, from, frameOf(TypeProxyResponse, ProxyResponse{
				RequestID: f.requestID,
				Error:     reason,
			}))
		}
	}
	return full
}

// sweepPendingLocked drops one key's requests that were never answered. The
// caller holds mu.
func sweepPendingLocked(keyPending map[string]pending) {
	now := time.Now()
	for id, p := range keyPending {
		if now.After(p.expires) {
			delete(keyPending, id)
		}
	}
}

// inFlightFromLocked counts one key's pending requests sent by from. The
// caller holds mu.
func inFlightFromLocked(keyPending map[string]pending, from Conn) int {
	n := 0
	for _, p := range keyPending {
		if p.from == from {
			n++
		}
	}
	return n
}

// enqueue hands one frame to a connection, or drops the connection if its
// queue is full. A dropped client reconnects and re-announces, whereas a relay
// stalled behind one bad link stops routing for the whole key. Eviction is
// safe because maxPendingPerSender keeps a sender from flooding a healthy
// target's queue; the rest of the traffic is bounded by the group size.
func (s *Server) enqueue(cl *client, frame []byte) {
	s.dropFull(offer(nil, cl, frame))
}

// offer queues frame for cl, or adds cl to full when its queue has no room.
// Join and leave offer under mu, so every sibling hears of an instance going
// and coming back in the order the registry saw it, and the old socket of an
// instance that reconnected at once cannot mark the new one offline.
func offer(full []*client, cl *client, frame []byte) []*client {
	select {
	case cl.send <- frame:
		return full
	default:
		return append(full, cl)
	}
}

// dropFull drops the connections whose queue had no room left. It takes
// s.mu, so the caller must not hold it.
func (s *Server) dropFull(full []*client) {
	for _, cl := range full {
		s.leave(cl.conn, fmt.Sprintf("its queue of %d frames was full", queueDepth))
	}
}

// writeLoop is the only goroutine that writes to a connection, which keeps a
// slow link off the routing path.
func (s *Server) writeLoop(cl *client) {
	// The writer owns the socket, so a dropped client is torn down without the
	// router waiting on a close handshake.
	defer func() { _ = cl.conn.CloseNow() }()
	for {
		// A stopped client must not keep draining its queue, and the select
		// below would pick a ready send about half the time.
		select {
		case <-cl.quit:
			return
		default:
		}
		var frame []byte
		select {
		case <-cl.quit:
			return
		case frame = <-cl.send:
		case frame = <-cl.refused:
		}
		if err := sendFrame(context.Background(), cl.conn, frame, writeTimeout); err != nil {
			why := "write: " + err.Error()
			if errors.Is(err, errStalled) {
				why = fmt.Sprintf("write: no progress for %s", writeTimeout)
			}
			s.leave(cl.conn, why)
			return
		}
	}
}

// ServeHTTP is the relay endpoint: one long-lived WebSocket per instance.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Refused before the upgrade, so a failing address costs one HTTP response
	// rather than a WebSocket and a goroutine. 429 because the caller should
	// slow down, not give up.
	var trusted []netip.Prefix
	if s.TrustedProxies != nil {
		trusted = s.TrustedProxies()
	}
	addr := clientAddr(r, trusted)
	if s.limiter.blocked(addr) {
		http.Error(w, "too many failed handshakes from this address", http.StatusTooManyRequests)
		return
	}

	c, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		// No origin check: there is no session or cookie to ride, the key in
		// the first frame is the only credential, and every legitimate client
		// is cross-origin.
		OriginPatterns: []string{"*"},
	})
	if err != nil {
		return
	}
	c.SetReadLimit(helloLimit)

	// Sent before the hello is read and never waited on, so a client that
	// writes its hello at once and skips frame types it does not know connects
	// without ever looking at it.
	challenge := make([]byte, challengeSize)
	if _, err := rand.Read(challenge); err != nil {
		_ = c.Close(websocket.StatusInternalError, "the relay has no randomness for a challenge")
		return
	}
	writeCtx, cancel := context.WithTimeout(r.Context(), writeTimeout)
	err = c.Write(writeCtx, websocket.MessageText, frameOf(TypeChallenge, Challenge{Nonce: challenge}))
	cancel()
	if err != nil {
		log.Printf("relay: a connection ended before its challenge went out: %v", err)
		_ = c.CloseNow()
		return
	}

	hello, err := readHello(r.Context(), c)
	if err != nil {
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			log.Printf("relay: a connection sent no hello within %s", helloTimeout)
		case errors.Is(err, errHungUp):
			// It tried no key and holds nothing open, so it is no failure.
			_ = c.CloseNow()
			return
		default:
			log.Printf("relay: a connection ended before its hello was accepted: %v", err)
		}
		s.failHandshake(addr)
		_ = c.Close(websocket.StatusPolicyViolation, "the first frame must be a hello with a relay key of at least 32 characters and an instance id")
		return
	}
	// Checked before Join, so an unserved key never enters the registry. The
	// close reason tells an instance whose key stopped matching what happened.
	if !s.admits(hello.Key) {
		log.Printf("relay: %s turned away: this relay does not serve its key", who(hello.Key, hello.Announce.InstanceID))
		s.failHandshake(addr)
		_ = c.Close(websocket.StatusPolicyViolation, errNotServed.Error())
		return
	}
	s.limiter.succeed(addr)
	if err := s.Join(hello.Key, c, hello.Announce, hello.proves(challenge, s.names(r))); err != nil {
		log.Printf("relay: %s turned away: %v", who(hello.Key, hello.Announce.InstanceID), err)
		_ = c.Close(websocket.StatusPolicyViolation, err.Error())
		return
	}
	c.SetReadLimit(readLimit)
	// Leave stops the writer, which closes the socket, so this is the whole
	// teardown. When the relay closed the socket itself, the connection has
	// already left with the real reason and this read error is only its echo.
	why := "its handler stopped"
	defer func() { s.leave(c, why) }()
	for {
		_, frame, err := c.Read(r.Context())
		if err != nil {
			why = "read: " + err.Error()
			return
		}
		s.Route(c, frame)
	}
}

// hungUp reports whether a read failed because the client went away, rather
// than for something it sent or kept from sending.
func hungUp(err error) bool {
	var op *net.OpError
	switch websocket.CloseStatus(err) {
	case websocket.StatusNormalClosure, websocket.StatusGoingAway:
		return true
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &op)
}

// readHello consumes the frame that authenticates a connection, on its own
// deadline, so an unauthenticated socket costs one goroutine for helloTimeout
// at most.
func readHello(ctx context.Context, c *websocket.Conn) (Hello, error) {
	ctx, cancel := context.WithTimeout(ctx, helloTimeout)
	defer cancel()
	_, frame, err := c.Read(ctx)
	if err != nil {
		if hungUp(err) {
			return Hello{}, fmt.Errorf("%w: %w", errHungUp, err)
		}
		return Hello{}, err
	}
	env, err := Decode(frame)
	if err != nil {
		return Hello{}, err
	}
	if env.Type != TypeHello {
		return Hello{}, errors.New("first frame is not a hello")
	}
	var h Hello
	if err := env.Into(&h); err != nil {
		return Hello{}, err
	}
	if len(h.Key) < minKeyLength || h.Announce.InstanceID == "" {
		return Hello{}, errors.New("hello carries no relay key, a key shorter than the minimum, or no instance id")
	}
	return h, nil
}
