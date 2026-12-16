package group

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/member"
	"github.com/junkerderprovinz/parleyport/kit/punch"
	"github.com/junkerderprovinz/parleyport/kit/relay"
	"github.com/junkerderprovinz/parleyport/kit/ygg"
)

// Two members whose nodes reach each other only through the relay's node
// punch a path between them and link their nodes over it, after which
// Yggdrasil carries their calls past the relay. The member with the lower id
// starts, so two members never punch each other twice at once.

const (
	punchPath = internalPrefix + "punch"
	// punchRetry is how long a member waits before it punches again to a
	// member it could not reach, or whose direct link ended.
	punchRetry = 10 * time.Minute
	// punchTimeout bounds one punch on either side.
	punchTimeout = 10 * time.Second
	// gatherTimeout bounds the wait for the relay's STUN answer and a
	// gateway's mapping.
	gatherTimeout = 3 * time.Second
	maxPunches    = 4
)

// punchOffer is what each side of a punch tells the other: the token both
// send with, the key of its node and where its port may be reached.
type punchOffer struct {
	Token      []byte   `json:"token"`
	Key        []byte   `json:"key"`
	Candidates []string `json:"candidates"`
}

// openPort opens the UDP port the group punches from and asks the gateway to
// forward it. A group without one still links through the relay, and a group
// behind a relay proxy goes without, since punching, STUN and the gateway
// would all show its address past the proxy.
func (g *Group) openPort(key ed25519.PrivateKey) *punch.Port {
	if g.proxy != nil {
		return nil
	}
	p, err := punch.Listen(key, ":0")
	if err != nil {
		log.Printf("group: no port to punch from: %v", err)
		return nil
	}
	g.wg.Go(func() {
		ctx, cancel := context.WithTimeout(g.ctx, 2*gatherTimeout)
		defer cancel()
		_, _ = p.Map(ctx)
	})
	return p
}

// stunAddr is where the relay answers STUN: its host on the port of its
// socket.
func (g *Group) stunAddr(ctx context.Context) netip.AddrPort {
	u, err := url.Parse(g.relayURL)
	if err != nil {
		return netip.AddrPort{}
	}
	port := u.Port()
	switch {
	case port != "":
	case u.Scheme == "ws" || u.Scheme == "http":
		port = "80"
	default:
		port = "443"
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	if err != nil || len(ips) == 0 {
		return netip.AddrPort{}
	}
	ap, err := netip.ParseAddrPort(net.JoinHostPort(ips[0].Unmap().String(), port))
	if err != nil {
		return netip.AddrPort{}
	}
	return ap
}

func (g *Group) candidates(ctx context.Context) []string {
	ctx, cancel := context.WithTimeout(ctx, gatherTimeout)
	defer cancel()
	var out []string
	for _, c := range g.punchPort().Candidates(ctx, g.stunAddr(ctx)) {
		out = append(out, c.String())
	}
	return out
}

func parseCandidates(in []string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, s := range in {
		if ap, err := netip.ParseAddrPort(s); err == nil && ap.Port() != 0 {
			out = append(out, ap)
		}
	}
	return out
}

// fitsWide reports whether key is the key of the node member id announced its
// Yggdrasil address for, or id announced none yet.
func (g *Group) fitsWide(id string, key []byte) bool {
	if len(key) != ed25519.PublicKeySize {
		return false
	}
	wide := g.wideOf(id)
	if wide == "" {
		return true
	}
	u, err := url.Parse(wide)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && ip == ygg.AddressFor(key)
}

// punchAll starts a punch to every approved member this instance should
// start one to.
func (g *Group) punchAll(now time.Time) {
	if g.punchPort() == nil || !g.linked() {
		return
	}
	var due []string
	view := g.look(now)
	g.mu.Lock()
	for id, m := range view {
		if m.Kind != member.KindInstance || m.State != StateApproved || !m.Online() || id < g.self ||
			g.wide[id] == "" || g.direct[id] || now.Sub(g.punched[id]) < punchRetry {
			continue
		}
		g.punched[id] = now
		due = append(due, id)
	}
	g.mu.Unlock()
	for _, id := range due {
		if !g.enter() {
			return
		}
		select {
		case g.punches <- struct{}{}:
		default:
			g.wg.Done()
			g.mu.Lock()
			delete(g.punched, id)
			g.mu.Unlock()
			continue
		}
		go func() {
			defer g.wg.Done()
			defer func() { <-g.punches }()
			g.punchTo(id)
		}()
	}
}

// punchTo offers member id a punch and runs the link that comes of it.
func (g *Group) punchTo(id string) {
	ctx, cancel := context.WithTimeout(g.ctx, punchTimeout+callTimeout)
	defer cancel()
	token := punch.NewToken()
	port, node := g.punchPort(), g.node()
	if port == nil || node == nil {
		return
	}
	body, _ := json.Marshal(punchOffer{Token: token[:], Key: node.PublicKey(), Candidates: g.candidates(ctx)})
	status, out, err := g.Call(ctx, id, http.MethodPost, punchPath, body)
	var ans punchOffer
	if err != nil || status != http.StatusOK || json.Unmarshal(out, &ans) != nil || !g.fitsWide(id, ans.Key) {
		return
	}
	pctx, pcancel := context.WithTimeout(ctx, punchTimeout)
	defer pcancel()
	conn, err := port.Connect(pctx, token, ed25519.PublicKey(ans.Key), parseCandidates(ans.Candidates), true)
	if err != nil {
		return
	}
	g.linkDirect(id, node, conn, ans.Key)
}

// answerPunch takes member id's offer of a punch: it starts its own side and
// answers with its candidates.
func (g *Group) answerPunch(id string, body []byte) (int, []byte) {
	var offer punchOffer
	port, node := g.punchPort(), g.node()
	if port == nil || node == nil || node.Links() == 0 {
		return http.StatusNotFound, nil
	}
	if json.Unmarshal(body, &offer) != nil || len(offer.Token) != len(punch.Token{}) || !g.fitsWide(id, offer.Key) {
		return http.StatusBadRequest, nil
	}
	if !g.enter() {
		return relay.StatusDrop, nil
	}
	g.mu.Lock()
	busy := g.direct[id]
	g.mu.Unlock()
	if busy {
		g.wg.Done()
		return http.StatusConflict, nil
	}
	ans, _ := json.Marshal(punchOffer{Token: offer.Token, Key: node.PublicKey(), Candidates: g.candidates(g.ctx)})
	go func() {
		defer g.wg.Done()
		ctx, cancel := context.WithTimeout(g.ctx, punchTimeout+callTimeout)
		defer cancel()
		conn, err := port.Connect(ctx, punch.Token(offer.Token), ed25519.PublicKey(offer.Key), parseCandidates(offer.Candidates), false)
		if err != nil {
			return
		}
		g.linkDirect(id, node, conn, offer.Key)
	}()
	return http.StatusOK, ans
}

// linkDirect runs the link from node to member id's node over conn until it
// ends.
func (g *Group) linkDirect(id string, node *ygg.Node, conn net.Conn, key []byte) {
	g.mu.Lock()
	g.direct[id] = true
	g.mu.Unlock()
	g.stir()
	_ = node.HandleConn(conn, ed25519.PublicKey(key))
	g.mu.Lock()
	delete(g.direct, id)
	g.punched[id] = time.Now()
	g.mu.Unlock()
	g.stir()
}
