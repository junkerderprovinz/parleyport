// Package group connects the instances of one app that share a phrase.
//
// Members on one network call each other directly, found by their multicast
// announce, by a sweep of the network or through the address a browser used.
// Members elsewhere call each other through a relay. Either way every call and
// answer is sealed and signed with the member's own key, and a direct call is
// tagged with the peer-auth key on top, so neither a relay nor the network in
// between can read, forge or replay one. A call goes as an age file to the
// member it is for once that member named its age recipient in an answer, and
// under the frame key before, which every member and the older ones read.
//
// The phrase only lets a device in to ask. Its key is pinned on its first
// signed call and refused until somebody at an instance approves it there.
// The approval, and a removal, are passed on to the other instances, which
// take them only from an instance they approved themselves.
//
// Roster says what an instance keeps of its group, and Import takes a group an
// app kept in a format of its own, or a decision an instance on that format
// passes on.
//
// A group moves to a new phrase with HandNewPhrase, which hands it to each
// instance sealed for that instance alone, and Previous, which carries who
// was approved or taken out over to it.
//
// An instance that serves a relay for its group names it in Self.ServedRelay,
// and the approved members dial it beside their own relay and call over it
// first.
//
// A fortress opens a second Group under its own domain with the same phrase,
// next to the app's own. Previous carries an app's pairing over to that
// phrase, and OnRemove keeps a removal in step between the two.
package group

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/keys"
	"github.com/junkerderprovinz/parleyport/kit/lan"
	"github.com/junkerderprovinz/parleyport/kit/member"
	"github.com/junkerderprovinz/parleyport/kit/relay"
	"github.com/junkerderprovinz/parleyport/kit/ygg"
)

// DirectPath is where an app mounts DirectHandler.
const DirectPath = "/api/group/call"

// MaxCallBytes is the most a call may carry. It keeps a call small enough for
// the direct route of every member, whatever wraps it on the way.
const MaxCallBytes = 1 << 20

// RelayMode is which relay a group uses for members it cannot reach directly.
type RelayMode string

// The relay modes. The zero value is RelayProject.
const (
	RelayProject RelayMode = "project"
	RelayOwn     RelayMode = "own"
	RelayOff     RelayMode = "off"
)

// Self is what the other members see of this instance.
type Self struct {
	Name string
	// Deployment is how it runs, such as "container" or "desktop".
	Deployment string
	// Address is where its web interface is.
	Address string
	// DirectURL is where DirectHandler answers, as far as the app can tell. An
	// address learned by NoteAddress takes its place.
	DirectURL string
	// WideURL is where DirectHandler also answers from beyond this network,
	// such as an address on Yggdrasil. Members learn it over the relay, while
	// those on the same network keep to DirectURL.
	WideURL string
	// ServedRelay is the address of the relay this instance serves for its
	// group, which the approved members dial beside their own. Empty serves
	// none.
	ServedRelay string
}

// Store keeps a group's state under the app's seal: who is approved, who was
// removed and the address learned for this instance. Load returns nothing for
// a group that never saved.
type Store interface {
	Load() ([]byte, error)
	Save([]byte) error
}

// Config is what a Group runs on. Domain, Secret or Keys, Identity and Store
// are required.
type Config struct {
	Domain keys.Domain
	// Signing names the labels calls and answers are signed under; the zero
	// value means Domain.Signing().
	Signing keys.Signing
	// Secret is what the phrase encodes.
	Secret []byte
	// Keys stand in for Secret on a device that keeps only the keys derived
	// from it under Domain.
	Keys keys.Set
	// JoinByPhrase makes a device that holds the phrase a member at once,
	// with nobody approving it. Remove still shuts its key out for good.
	JoinByPhrase bool
	// Previous is the secret the group was paired under before, when it moves
	// to a new phrase. Who was approved or taken out under it stays so under
	// Secret; a store written under any other phrase starts over.
	Previous []byte
	// PreviousKeys stand in for Previous on a device that keeps only keys.
	PreviousKeys keys.Set
	// Identity is this instance's member key, of kind member.KindInstance.
	Identity member.Identity
	Self     Self
	Relay    RelayMode
	// RelayURL is the own relay's address, for RelayOwn.
	RelayURL string
	// RelayProxy is the SOCKS5 proxy the own relay is reached through, as a
	// socks5:// or socks5h:// address, such as Tor's for a relay on an onion
	// address; the proxy resolves every name either way. A call to a member's
	// address beyond this network goes through it as well, and the group
	// punches no links and maps no port on the gateway, so only what stays on
	// this network passes the proxy by. Empty dials the relay directly.
	RelayProxy string
	// LAN is where members on this network announce themselves, already
	// started by the app; nil finds them through the relay alone.
	LAN   *lan.Service
	Store Store
	// OnRemoved runs, at most once and on its own goroutine, when an approved
	// instance says this one was taken out of the group. The app leaves it.
	OnRemoved func()
	// OnRemove runs once for every other member taken out here, whether by
	// Remove or as another instance passed it on.
	OnRemove func(id string)
	// OnLeave runs once for every other member that left the group, here or
	// as another instance passed it on. Leaving is no removal: the member
	// took its key away itself.
	OnLeave func(id string)
	// Kinds are the kinds of member the group takes, instances among them
	// whatever it says; empty takes every kind. A member of another kind is
	// neither listed nor pinned, and its calls are refused.
	Kinds []member.Kind
	// Ports are where the app's instances take direct calls, besides the port
	// of Self.DirectURL. An address that is named rather than announced is
	// dialed only on these ports.
	Ports []int
	// MaxAnswerBytes is the most the app may answer a direct call with, and
	// what this instance reads of a direct answer, 4 MiB when zero.
	MaxAnswerBytes int
	// MaxRelayAnswerBytes is the most the app may answer a call over the
	// relay with, 4 MiB when zero. A relay frame carries no more than
	// relay.MaxAnswerBytes, about 9 MiB, so a larger value counts as that
	// and a larger answer is refused with answerTooLarge rather than cost the
	// relay connection.
	MaxRelayAnswerBytes int
	// OnChange runs whenever what Members lists changes (a member comes or
	// goes, waits, is approved or taken out, or is reached another way) and
	// whenever the relay connection comes up or drops, as RelayConnected
	// reports it. It runs on a goroutine of its own, never twice at once, a
	// burst of changes coming as one call, and must not call Close.
	OnChange func()
	// Stream answers the members' calls to Stream, which come on the direct route
	// or over a bridge at the relay, and sees each caller through CallerOf. It
	// answers a 200 with a Content-Length and then the body, of any size; any
	// other status is a refusal, no larger than 64 KiB. nil sends no streams.
	Stream http.Handler
	// Upload answers the members' calls to Upload, which come from instances on
	// the direct route or over a bridge at the relay, and sees each caller through
	// CallerOf. The request's ContentLength is the announced length, and its body
	// fails with ErrStreamBroken where it would end if the upload arrived damaged,
	// so the app keeps it only after reading to io.EOF. nil takes no uploads.
	Upload http.Handler
	// Vouch reports whether an instance this one has not approved is a
	// member already by some other account, such as the fortress the group
	// runs in. Such an instance is approved on its first signed call or
	// answer, without anybody approving it. A member taken out stays out.
	Vouch func(id string, key ed25519.PublicKey) bool
	// VouchedOnly serves the instances Vouch vouches for and nobody else,
	// whatever the phrase says: a stranger is refused without its key being
	// pinned, and stops listing this instance once it has been refused.
	VouchedOnly bool
	// MayJoin, in a group that takes everyone holding the phrase, is asked
	// before a member the phrase alone lets in is first met here, by a call or
	// an answer. It runs without the group's lock and may call the members
	// met before; false refuses the newcomer as a stranger. nil takes everyone
	// the phrase lets in.
	MayJoin func(ctx context.Context, id string) bool
	// OnNewPhrase keeps the new phrase an approved instance hands this one
	// with HandNewPhrase, once whoever it names as taken out is out here and
	// the group takes nobody new on this phrase. The app then opens the group
	// on it, with the secret it holds now as Previous. It may get the same
	// phrase twice. nil takes none, and so does a group opened on keys alone.
	OnNewPhrase func(NewPhrase) error
}

// State is where a member stands with this instance.
type State string

// The states of a member.
const (
	// StateUnknown is a member this instance sees but that never signed a
	// call here.
	StateUnknown State = ""
	// StatePending is a member whose key is pinned and waits for approval.
	StatePending State = "pending"
	// StateApproved is a member whose calls are served.
	StateApproved State = "approved"
)

// Member is another member of the group as this instance knows it.
type Member struct {
	ID         string
	Kind       member.Kind
	Name       string
	Deployment string
	// Address is where its web interface is.
	Address string
	// Key is its member key once it signed a call here.
	Key   ed25519.PublicKey
	State State
	// ApprovalFrom is the instance that passed its approval on to this one,
	// empty for a member approved here.
	ApprovalFrom string
	// Out means it stepped out of the group itself. It keeps its place and
	// is back with its next call.
	Out bool
	// Direct means it is reachable on this network now, Relay that it is on
	// the relay now. A member with neither is away.
	Direct bool
	Relay  bool
	// Linked means a link punched past the relay carries its Yggdrasil
	// traffic. Without one, that traffic goes through the relay's node.
	Linked bool
	// Awaiting means it said recently that this instance waits for its
	// approval there.
	Awaiting bool
	LastSeen time.Time
	// ServedRelay is the relay an approved instance said it serves.
	ServedRelay string
	// Met is when it first signed a call or an answer here under the
	// group's phrase, zero for a member that came over from Previous and has
	// not done so since.
	Met time.Time

	vouched bool
}

// Online reports whether m can be called now.
func (m Member) Online() bool { return m.Direct || m.Relay }

// Errors of Call, Approve and Remove.
var (
	ErrUnreachable  = errors.New("group: the member is not reachable")
	ErrTooLarge     = errors.New("group: the call carries more than MaxCallBytes")
	ErrNoSuchMember = errors.New("group: no member with that id signed a call here")
	ErrRemoved      = errors.New("group: that member was taken out of the group")
	// ErrStranger is what answers at a member's address when it is no member
	// of the group, such as an instance paired under another phrase.
	ErrStranger = errors.New("group: what answers there is no member of this group")
)

// StatusError is a direct call answered with an HTTP status that no group
// sends, such as a guard of the app in front of DirectPath that turned the
// call away before it reached the group.
type StatusError struct {
	Address string
	Status  int
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("group: %s answered the direct call with HTTP %d", e.Address, e.Status)
}

// Group is this instance's side of its group.
type Group struct {
	serve    http.Handler
	stream   http.Handler
	upload   http.Handler
	self     string
	identity member.Identity
	signing  keys.Signing
	frameKey []byte
	peerAuth []byte
	headers  headers
	info     Self
	store    Store
	lan      *lan.Service
	client   *relay.Client
	yggUp    atomic.Pointer[wideNode]
	yggMu    sync.Mutex
	// linkWaiting is set while a goroutine waits for the link to count.
	linkWaiting atomic.Bool
	relayURL    string
	proxy       *url.URL
	punches     chan struct{}
	onRemoved   func()
	onRemove    func(id string)
	onLeave     func(id string)
	onChange    func()
	vouch       func(string, ed25519.PublicKey) bool
	byPhrase    bool
	vouchedOnly bool
	mayJoin     func(context.Context, string) bool
	onNewPhrase func(NewPhrase) error
	domain      keys.Domain
	secret      []byte
	kinds       []member.Kind
	ports       []string
	maxAnswer   int
	maxRelay    int

	recipients *relay.Recipients
	replay     *relay.ReplayGuard
	limits     *memberLimits
	hc         *http.Client
	streamer   *http.Client
	uploader   *http.Client
	slots      chan struct{}
	untagged   untagged
	heads      heads
	streams    chan struct{}
	uploads    chan struct{}
	bridging   chan struct{}
	probing    chan struct{}
	kick       chan struct{}
	stirred    chan struct{}
	removed    sync.Once
	follows    atomic.Pointer[followed]
	followMu   sync.Mutex
	unfollowed bool
	configured string
	groupKey   string
	// left is set once this instance left the group. The members turn it
	// away as one taken out from then on, and that refusal is no removal.
	left atomic.Bool
	// steppedOut is set once this instance stepped out. Any other call than
	// its word of that would bring it back.
	steppedOut atomic.Bool

	mu     sync.Mutex
	st     state
	dirty  bool
	closed bool
	addrs  map[string]*remoteAddr
	// wide is where each member takes calls over Yggdrasil.
	wide map[string]string
	// wideAsked is when each member was last asked for its Yggdrasil address.
	wideAsked map[string]time.Time
	// wideOwed are the members that asked for this instance's Yggdrasil
	// address while it had none to tell.
	wideOwed map[string]bool
	// direct are the members linked to this instance's node over a punched
	// path, punched when this instance last tried.
	direct   map[string]bool
	punched  map[string]time.Time
	failed   map[string]time.Time
	awaiting map[string]time.Time
	offered  map[string]offer
	// closedSince is when the group stopped taking newcomers, zero while it
	// takes them.
	closedSince time.Time
	// keepsKnown keeps serving the members pinned before closedSince,
	// met here under this phrase or not.
	keepsKnown bool
	// shutOut is when a member last turned this instance away with
	// ClosedUntilNewPhrase.
	shutOut time.Time
	// strangerTo are the instances that refused this one as a stranger, each
	// with when it was asked again. They are neither listed nor served until
	// they answer.
	strangerTo map[string]time.Time
	heard      map[string]bool
	greeted    map[string]time.Time
	synced     map[string]time.Time
	arrived    map[string]time.Time
	swept      time.Time
	// served is the relay each instance said it serves, and servedAsked
	// when each approved instance last told.
	served      map[string]string
	servedAsked map[string]time.Time
	// transfers are the streams and uploads under way.
	transfers map[*transfer]bool

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
	// passing counts the decisions on their way to other instances, which
	// Close lets arrive before it cancels anything.
	passing sync.WaitGroup
}

// Open joins the group cfg names and answers the calls of its members with
// serve, which sees each caller through CallerOf. It returns at once; the
// relay, the network and the members are reached in the background.
func Open(cfg Config, serve http.Handler) (*Group, error) {
	switch {
	case cfg.Domain == "":
		return nil, errors.New("group: no domain")
	case len(cfg.Secret) == 0 && !cfg.Keys.Complete():
		return nil, errors.New("group: no secret and no complete keys")
	case cfg.Identity.Kind() != member.KindInstance:
		return nil, errors.New("group: the identity has to be an instance's")
	case cfg.Store == nil:
		return nil, errors.New("group: no store")
	}
	signing := cfg.Signing
	if signing == (keys.Signing{}) {
		signing = cfg.Domain.Signing()
	}
	set := cfg.Keys
	if len(cfg.Secret) > 0 {
		set = cfg.Domain.Keys(cfg.Secret)
	}
	groupKey := set.Group
	raw, err := cfg.Store.Load()
	if err != nil {
		return nil, fmt.Errorf("group: reading the store: %w", err)
	}
	previous := cfg.PreviousKeys.Group
	if len(cfg.Previous) > 0 {
		previous = cfg.Domain.GroupKey(cfg.Previous)
	}
	st, moved, err := loadState(raw, groupKey, previous)
	if err != nil {
		return nil, err
	}
	proxy, err := relayProxy(cfg)
	if err != nil {
		return nil, err
	}
	cfg.Self.Name = relay.ClipName(cfg.Self.Name)
	cfg.Self.Address = relay.FitAddress(cfg.Self.Address)
	cfg.Self.ServedRelay = strings.TrimSpace(cfg.Self.ServedRelay)

	ctx, cancel := context.WithCancel(context.Background())
	g := &Group{
		serve:       serve,
		stream:      cfg.Stream,
		upload:      cfg.Upload,
		self:        cfg.Identity.ID(),
		identity:    cfg.Identity,
		signing:     signing,
		frameKey:    bytes.Clone(set.Frame),
		peerAuth:    bytes.Clone(set.PeerAuth),
		headers:     headersFor(cfg.Domain),
		info:        cfg.Self,
		store:       cfg.Store,
		lan:         cfg.LAN,
		onRemoved:   cfg.OnRemoved,
		onRemove:    cfg.OnRemove,
		onLeave:     cfg.OnLeave,
		onChange:    cfg.OnChange,
		vouch:       cfg.Vouch,
		byPhrase:    cfg.JoinByPhrase,
		vouchedOnly: cfg.VouchedOnly,
		mayJoin:     cfg.MayJoin,
		onNewPhrase: cfg.OnNewPhrase,
		domain:      cfg.Domain,
		secret:      bytes.Clone(cfg.Secret),
		kinds:       slices.Clone(cfg.Kinds),
		ports:       portNames(cfg.Ports),
		maxAnswer:   cmp.Or(cfg.MaxAnswerBytes, maxAnswerBytes),
		maxRelay:    min(cmp.Or(cfg.MaxRelayAnswerBytes, maxAnswerBytes), relay.MaxAnswerBytes),
		replay:      relay.NewReplayGuard(),
		limits:      newMemberLimits(),
		slots:       make(chan struct{}, maxDirectCalls),
		streams:     make(chan struct{}, maxStreams),
		uploads:     make(chan struct{}, maxStreams),
		bridging:    make(chan struct{}, maxBridges),
		probing:     make(chan struct{}, maxProbeBacks),
		kick:        make(chan struct{}, 1),
		stirred:     make(chan struct{}, 1),
		st:          st,
		dirty:       moved,
		addrs:       map[string]*remoteAddr{},
		wide:        map[string]string{},
		wideAsked:   map[string]time.Time{},
		wideOwed:    map[string]bool{},
		direct:      map[string]bool{},
		punched:     map[string]time.Time{},
		punches:     make(chan struct{}, maxPunches),
		relayURL:    cfg.RelayURL,
		proxy:       proxy,
		failed:      map[string]time.Time{},
		awaiting:    map[string]time.Time{},
		offered:     map[string]offer{},
		strangerTo:  map[string]time.Time{},
		heard:       map[string]bool{},
		greeted:     map[string]time.Time{},
		synced:      map[string]time.Time{},
		arrived:     map[string]time.Time{},
		served:      map[string]string{},
		servedAsked: map[string]time.Time{},
		transfers:   map[*transfer]bool{},
		groupKey:    groupKey,
		ctx:         ctx,
		cancel:      cancel,
	}
	g.recipients = relay.NewRecipients(st.Recipients, g.keepRecipient)
	g.hc = directClient(g.dialDirect, proxy)
	// A stream takes as long as it takes; its context bounds it.
	g.streamer = &http.Client{Transport: g.hc.Transport, CheckRedirect: g.hc.CheckRedirect}
	// An upload waits for the app to want its body before it sends it.
	expecting := g.hc.Transport.(*http.Transport).Clone()
	expecting.ExpectContinueTimeout = callTimeout
	g.uploader = &http.Client{Transport: expecting, CheckRedirect: g.hc.CheckRedirect}
	now := time.Now()
	for id, rec := range st.Members {
		// The ports may have changed since the address was kept.
		if _, ok := g.nearby(rec.Direct); ok {
			g.addrs[id] = &remoteAddr{url: rec.Direct, name: rec.Name, deployment: rec.Deployment, noted: now}
		}
	}
	url, err := relayURL(cfg)
	if err == nil && url != "" {
		g.configured = url
		g.client, err = g.dial(url, g.handle)
	}
	if err != nil {
		cancel()
		return nil, err
	}
	if g.client != nil {
		g.startYggdrasil(cfg.Identity.Yggdrasil(string(cfg.Domain)))
	}
	if g.onChange != nil {
		listed := g.digest()
		g.wg.Go(func() { g.watch(listed) })
	}
	if g.lan != nil {
		g.lan.SetAccept(g.acceptAnnounce)
		g.announce()
	}
	if g.client != nil {
		g.client.Start()
	}
	g.wg.Go(g.run)
	return g, nil
}

// projectRelay is the relay RelayProject dials.
var projectRelay = relay.DefaultURL

// relayURL is the relay cfg names, "" for none.
func relayURL(cfg Config) (string, error) {
	switch cfg.Relay {
	case RelayProject, "":
		return projectRelay, nil
	case RelayOwn:
		return cfg.RelayURL, nil
	case RelayOff:
		return "", nil
	}
	return "", fmt.Errorf("group: unknown relay mode %q", cfg.Relay)
}

// relayProxy is the proxy cfg reaches its relay through, nil for none. A
// proxy goes with an own relay alone: dropped quietly for any other mode, it
// would let through what its owner meant to hide.
func relayProxy(cfg Config) (*url.URL, error) {
	raw := strings.TrimSpace(cfg.RelayProxy)
	if raw == "" {
		return nil, nil
	}
	if cfg.Relay != RelayOwn {
		return nil, errors.New("group: a relay proxy needs a relay of the group's own")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "socks5" && u.Scheme != "socks5h" || u.Hostname() == "" {
		return nil, errors.New("group: the relay proxy is no socks5:// or socks5h:// address")
	}
	if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
		return nil, errors.New("group: the relay proxy names no port")
	}
	return u, nil
}

func (g *Group) dial(url string, serve relay.ProxyHandler) (*relay.Client, error) {
	id := g.identity
	self := g.selfInfo()
	return relay.NewClient(relay.ClientOptions{
		URL:        url,
		Key:        g.groupKey,
		FrameKey:   g.frameKey,
		Signing:    g.signing,
		Self:       relay.Announce{Name: self.Name, Deployment: self.Deployment, Address: self.Address},
		Identity:   &id,
		Trusts:     g.trustsAnswer,
		Serve:      serve,
		OnChange:   g.poke,
		Recipients: g.recipients,
		Proxy:      g.proxy,
	})
}

// keepRecipient has a recipient just learned written with the next save.
func (g *Group) keepRecipient(string, string) {
	g.mu.Lock()
	g.dirty = true
	g.mu.Unlock()
}

// directClient calls members at their own addresses, through proxy those
// that are neither on this network nor on Yggdrasil. Instances serve
// self-signed certificates, so there is nothing to verify against: calls and
// answers are sealed and signed with member keys, and the channel relies on
// TLS for neither secrecy nor authenticity.
func directClient(dial func(ctx context.Context, network, addr string) (net.Conn, error), proxy *url.URL) *http.Client {
	var via func(*http.Request) (*url.URL, error)
	if proxy != nil {
		via = func(r *http.Request) (*url.URL, error) {
			ip, err := netip.ParseAddr(r.URL.Hostname())
			if err == nil && (lan.PrivateIPv4(ip.Unmap()) || ip.IsLoopback() || ygg.Owns(ip)) {
				return nil, nil
			}
			return proxy, nil
		}
	}
	return &http.Client{
		Timeout: callTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			Proxy:               via,
			DialContext:         dial,
			TLSHandshakeTimeout: directDialTimeout,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // G402: see the comment above
		},
	}
}

// Close leaves the relay and the network, waits for every call this group
// serves or makes in the background, and saves what changed. A closed group
// answers direct calls like an instance in no group.
func (g *Group) Close() error {
	g.closeOnce.Do(func() {
		g.look(time.Now())
		g.mu.Lock()
		g.closed = true
		g.mu.Unlock()
		g.passing.Wait()
		g.cancel()
		g.stopYggdrasil()
		if g.client != nil {
			_ = g.client.Close()
		}
		g.unfollow()
		if g.lan != nil {
			g.lan.SetSelf(lan.Peer{}, nil)
			g.lan.SetAccept(nil)
		}
		g.wg.Wait()
		g.mu.Lock()
		if g.dirty {
			g.closeErr = g.saveLocked()
		}
		g.mu.Unlock()
		g.hc.CloseIdleConnections()
	})
	return g.closeErr
}

// enter counts one more piece of work Close has to wait for, or reports false
// once the group is closed. Every enter that returns true is ended by
// g.wg.Done.
func (g *Group) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return false
	}
	g.wg.Add(1)
	return true
}

// poke asks the background loop to look around now rather than at its next
// tick, such as when somebody arrives on the relay or the network.
func (g *Group) poke() {
	select {
	case g.kick <- struct{}{}:
	default:
	}
	g.stir()
}

// stir has the app told if what Members lists or the relay connection changed.
func (g *Group) stir() {
	select {
	case g.stirred <- struct{}{}:
	default:
	}
}

// watch calls onChange whenever digest says something else than listed, what
// it said last, until Close.
func (g *Group) watch(listed string) {
	for {
		select {
		case <-g.ctx.Done():
			return
		case <-g.stirred:
		}
		if now := g.digest(); now != listed {
			listed = now
			g.onChange()
		}
	}
}

// digest is whether the relay is connected, who on it runs an older version
// and what Members lists, but for the last-seen times, which move whenever a
// member is online.
func (g *Group) digest() string {
	var b strings.Builder
	url, connected := g.Following()
	fmt.Fprintf(&b, "relay %t %q %q %t\n", g.RelayConnected(), g.Older(), url, connected)
	for _, m := range g.Members() {
		fmt.Fprintf(&b, "%s %s %s %q %q %t %t %t %q\n", m.ID, m.Kind, m.State, m.Name, m.Deployment, m.Direct, m.Relay, m.Awaiting, m.ServedRelay)
	}
	return b.String()
}

// SetSelf changes what the other members see of this instance, such as when
// its owner renames it. It goes out on the network at once, and the relay
// connections are made again with it, so members there see it leave and come
// back. A changed ServedRelay is told to every approved instance in reach.
func (g *Group) SetSelf(s Self) {
	s.Name = relay.ClipName(s.Name)
	s.Address = relay.FitAddress(s.Address)
	s.ServedRelay = strings.TrimSpace(s.ServedRelay)
	g.mu.Lock()
	moved := g.info.ServedRelay != s.ServedRelay
	g.info = s
	if moved {
		clear(g.servedAsked)
	}
	g.mu.Unlock()
	g.announce()
	for _, c := range g.relays() {
		c.SetSelf(relay.Announce{Name: s.Name, Deployment: s.Deployment, Address: s.Address})
	}
	if moved {
		g.poke()
	}
}

// selfInfo is what this instance goes by now.
func (g *Group) selfInfo() Self {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.info
}

// Older lists the names of the devices on the relay that hold the phrase but
// run a version of the app from before its group moved to this package. They
// cannot reach the members, nor the members them, until they are updated.
func (g *Group) Older() []string {
	if g.client == nil {
		return nil
	}
	var out []string
	for _, a := range g.client.Older() {
		out = append(out, a.Name)
	}
	sort.Strings(out)
	return out
}

// Retire notes, the first time it runs, that the members of the group are
// moving to another phrase, and returns when that was. The store keeps it,
// and the group the members move to starts without it.
func (g *Group) Retire() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.st.Retired.IsZero() {
		g.st.Retired = time.Now().Round(0)
		if g.saveLocked() != nil {
			g.dirty = true
		}
	}
	return g.st.Retired
}

// CloseToNew takes nobody new into the group from now on, whatever the
// phrase says, and forgets every member first met here after since. Such a
// member, and one never met here, is refused as a stranger and handed
// nothing; a later call with an earlier since forgets more.
func (g *Group) CloseToNew(since time.Time) { g.close(since, false) }

// TakeNoNew takes nobody new into the group from now on, whatever the phrase
// says, and forgets every member first pinned here after since. Unlike
// CloseToNew it keeps the members pinned before, met here under this phrase
// or not, such as those it took along to a changed phrase. A newcomer is
// refused with ClosedUntilNewPhrase.
func (g *Group) TakeNoNew(since time.Time) { g.close(since, true) }

func (g *Group) close(since time.Time, keepKnown bool) {
	g.mu.Lock()
	if g.closedSince.IsZero() {
		g.keepsKnown = keepKnown
	} else {
		g.keepsKnown = g.keepsKnown && keepKnown
	}
	if g.closedSince.IsZero() || since.Before(g.closedSince) {
		g.closedSince = since
		for id, rec := range g.st.Members {
			first := rec.Met
			if g.keepsKnown {
				first = rec.Pinned
			}
			if first.After(since) {
				delete(g.st.Members, id)
				g.endTransfersLocked(id)
				g.dirty = true
			}
		}
	}
	g.mu.Unlock()
	g.stir()
}

// ForgetVouched forgets every member first pinned here after since that only
// Vouch let in and that it vouches for no more. A member approved by hand
// stays, and nobody counts as taken out.
func (g *Group) ForgetVouched(since time.Time) {
	if g.vouch == nil {
		return
	}
	late := map[string]record{}
	g.mu.Lock()
	for id, rec := range g.st.Members {
		if rec.Vouched && rec.Pinned.After(since) {
			late[id] = rec
		}
	}
	g.mu.Unlock()
	for id, rec := range late {
		if g.vouch(id, rec.Key) {
			continue
		}
		g.mu.Lock()
		delete(g.st.Members, id)
		g.dropLocked(id)
		g.dirty = true
		g.mu.Unlock()
	}
	g.stir()
}

// closedRefusalLocked is how a closed group turns a newcomer away.
func (g *Group) closedRefusalLocked() *refusal {
	if g.keepsKnown && !g.vouchedOnly {
		return newPhraseRefusal
	}
	return strangerRefusal
}

// ShutOut reports whether a member turned this instance away lately because
// the group takes nobody new until its phrase changes.
func (g *Group) ShutOut() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.shutOut.IsZero() && time.Since(g.shutOut) < awaitWindow
}

// closedToLocked reports whether the group, closed to newcomers, refuses the
// member rec is kept for.
func (g *Group) closedToLocked(rec record) bool {
	switch {
	case g.closedSince.IsZero():
		return false
	case g.keepsKnown:
		return rec.Pinned.After(g.closedSince)
	}
	return rec.Met.IsZero() || rec.Met.After(g.closedSince)
}

// asks reports whether MayJoin has to be asked before member id is met here.
func (g *Group) asks(id string, vouched bool) bool {
	if g.mayJoin == nil || !g.byPhrase || vouched {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	rec, ok := g.st.Members[id]
	_, removed := g.st.Removed[id]
	return g.closedSince.IsZero() && !removed && (!ok || rec.Met.IsZero())
}

// RelayConnected reports whether the relay socket is up, which an empty member
// list cannot tell.
func (g *Group) RelayConnected() bool {
	return g.client != nil && g.client.Connected()
}

// RelayUsage reports what the relay's bridges carried for this group today
// and its daily limit, 0 for none, false while the relay has said nothing.
func (g *Group) RelayUsage() (relay.Usage, bool) {
	if g.client == nil {
		return relay.Usage{}, false
	}
	return g.client.Usage()
}

// Members lists every member this instance can call now or knows from before,
// this one excluded, sorted by name.
func (g *Group) Members() []Member {
	view := g.look(time.Now())
	out := make([]Member, 0, len(view))
	for _, m := range view {
		out = append(out, *m)
	}
	sortMembers(out)
	return out
}

func sortMembers(ms []Member) {
	sort.Slice(ms, func(i, j int) bool {
		if ms[i].Name != ms[j].Name {
			return ms[i].Name < ms[j].Name
		}
		return ms[i].ID < ms[j].ID
	})
}

// look merges what the network, the relay and the store say about each
// member, and records in the store what it saw of the ones known there.
func (g *Group) look(now time.Time) map[string]*Member {
	var peers []lan.Peer
	if g.lan != nil {
		peers = g.lan.Members()
	}
	var sibs []relay.Announce
	for _, c := range g.relays() {
		sibs = append(sibs, c.Siblings()...)
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	view := map[string]*Member{}
	get := func(id string, kind member.Kind) *Member {
		m := view[id]
		if m == nil {
			m = &Member{ID: id, Kind: kind}
			view[id] = m
		}
		return m
	}
	for _, p := range peers {
		m := get(p.ID, member.KindInstance)
		fill(m, p.Name, p.Deployment, p.Address)
		m.Direct = !g.downLocked(p.URL, now)
	}
	for _, s := range sibs {
		id, kind := s.InstanceID, member.KindInstance
		if s.Client {
			if s.Member != "" {
				id = s.Member
			}
			if kind = member.Kind(s.Deployment); kindOfID(id) != kind || !g.takes(kind) {
				continue
			}
		}
		m := get(id, kind)
		fill(m, s.Name, s.Deployment, s.Address)
		m.Relay = true
	}
	for id, a := range g.addrs {
		if g.confirmedLocked(a, now) {
			m := get(id, member.KindInstance)
			fill(m, a.name, a.deployment, "")
			m.Direct = true
		}
	}
	for id, rec := range g.st.Members {
		m := get(id, rec.Kind)
		m.Key, m.State, m.ApprovalFrom, m.Met, m.Out = rec.Key, rec.state(), rec.ApprovalFrom, rec.Met, rec.Out != 0
		if rec.Approved {
			m.ServedRelay = g.served[id]
		}
		if m.Online() {
			if rec.seenAs(m, now) {
				g.st.Members[id] = rec
				g.dirty = true
			}
		} else {
			fill(m, rec.Name, rec.Deployment, rec.Address)
			m.LastSeen = rec.Seen
			if rec.Used.After(m.LastSeen) {
				m.LastSeen = rec.Used
			}
		}
	}
	for id := range g.direct {
		if m := view[id]; m != nil {
			m.Linked = true
		}
	}
	for id, m := range view {
		_, left := g.st.Left[id]
		_, stranger := g.strangerTo[id]
		if _, gone := g.st.Removed[id]; gone || left || id == g.self || stranger {
			delete(view, id)
			continue
		}
		if m.Online() {
			m.LastSeen = now
		}
		if at, ok := g.awaiting[id]; ok && now.Sub(at) < awaitWindow {
			m.Awaiting = true
		}
	}
	return view
}

// takes reports whether the group takes members of kind.
func (g *Group) takes(kind member.Kind) bool {
	return kind == member.KindInstance || len(g.kinds) == 0 || slices.Contains(g.kinds, kind)
}

// fill sets what m does not know yet.
func fill(m *Member, name, deployment, address string) {
	if m.Name == "" {
		m.Name = name
	}
	if m.Deployment == "" {
		m.Deployment = deployment
	}
	if m.Address == "" {
		m.Address = address
	}
}

// Caller is the member a call came from: the id its pinned key speaks for.
type Caller struct {
	ID   string
	Kind member.Kind
	Key  ed25519.PublicKey
}

type callerKey struct{}

// CallerOf returns the member a call into this instance came from. Every call
// the handler given to Open serves has one.
func CallerOf(ctx context.Context) (Caller, bool) {
	c, ok := ctx.Value(callerKey{}).(Caller)
	return c, ok
}

// hello is what a member tells another that asks who it is.
type hello struct {
	ID         string `json:"id"`
	Name       string `json:"name,omitempty"`
	Deployment string `json:"deployment,omitempty"`
	URL        string `json:"url,omitempty"`
	Address    string `json:"address,omitempty"`
	// Ygg is where the member takes calls over Yggdrasil.
	Ygg string `json:"ygg,omitempty"`
	// Relay is the relay the member serves for the group.
	Relay string `json:"relay,omitempty"`
}

// hello is what this instance tells about itself, with the relay it serves
// for a caller it approved.
func (g *Group) hello(approved bool) []byte {
	info := g.selfInfo()
	h := hello{ID: g.self, Name: info.Name, Deployment: info.Deployment, URL: cmp.Or(info.WideURL, g.directURL()), Address: info.Address, Ygg: g.wideURL()}
	if approved {
		h.Relay = info.ServedRelay
	}
	b, _ := json.Marshal(h)
	return b
}

// ClosedUntilNewPhrase is the code a member of a group closed with TakeNoNew
// refuses a newcomer with, such as a fortress after a removal. The newcomer
// gets in once the phrase changed and it holds the new one; ShutOut tells it.
const ClosedUntilNewPhrase = "closedUntilNewPhrase"
