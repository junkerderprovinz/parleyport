package group

import (
	"context"
	"strings"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/member"
	"github.com/junkerderprovinz/parleyport/kit/relay"
)

// An instance may serve a relay for its group at its own address and name it
// in Self.ServedRelay. The other members dial that relay beside the one they
// are configured for and call over it first. The configured relay stays where
// everybody meets: a member that was away while the relay moved, a phone that
// knows no other, and everybody once the served relay goes. So nobody is ever
// stranded on a relay the rest left, and moving takes no step anyone could
// miss.

// servedEvery is how often an approved instance is asked again which relay it
// serves, for a member that missed the word when it changed.
const servedEvery = 2 * time.Minute

// followed is the served relay this instance dials beside its own. c is nil
// for an address the relay client refused.
type followed struct {
	url string
	c   *relay.Client
}

// arrivedKey marks a call that came over the followed relay with its client.
type arrivedKey struct{}

// Following is the relay a member of the group serves that this instance
// dials beside its configured one, "" for none, and whether it is connected
// there.
func (g *Group) Following() (string, bool) {
	f := g.follows.Load()
	if f == nil {
		return "", false
	}
	return f.url, f.c != nil && f.c.Connected()
}

// relays are this instance's relay connections, the followed one first.
func (g *Group) relays() []*relay.Client {
	var out []*relay.Client
	if f := g.follows.Load(); f != nil && f.c != nil {
		out = append(out, f.c)
	}
	if g.client != nil {
		out = append(out, g.client)
	}
	return out
}

// relaysTo are the relay connections instance id is on, in the order a call
// tries them.
func (g *Group) relaysTo(id string) []*relay.Client {
	var out []*relay.Client
	for _, c := range g.relays() {
		for _, s := range c.Siblings() {
			if s.InstanceID == id && !s.Client {
				out = append(out, c)
				break
			}
		}
	}
	return out
}

// noteServed records the relay instance id says it serves, "" for none.
func (g *Group) noteServed(id, url string) {
	url = strings.TrimSpace(url)
	g.mu.Lock()
	changed := g.served[id] != url
	if url == "" {
		delete(g.served, id)
	} else {
		g.served[id] = url
	}
	g.mu.Unlock()
	if changed {
		g.poke()
	}
}

// servedChoice is the relay to follow: of those this instance and the
// approved instances serve, the one whose server has the lowest id, so the
// group gathers on one. It is "" for an instance with no relay of its own and
// when the choice is that relay.
func (g *Group) servedChoice() string {
	if g.client == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	url, by := g.info.ServedRelay, ""
	if url != "" {
		by = g.self
	}
	for id, u := range g.served {
		rec, ok := g.st.Members[id]
		if ok && rec.Approved && rec.Kind == member.KindInstance && (by == "" || id < by) {
			url, by = u, id
		}
	}
	if url == "" || relay.SameRelay(url, g.configured) {
		return ""
	}
	return url
}

// follow dials the relay servedChoice names and hangs up on the one followed
// before.
func (g *Group) follow() {
	want := g.servedChoice()
	g.followMu.Lock()
	was := g.follows.Load()
	if g.unfollowed || was == nil && want == "" || was != nil && was.url == want {
		g.followMu.Unlock()
		return
	}
	var next *followed
	if want != "" {
		var c *relay.Client
		c, err := g.dial(want, func(ctx context.Context, call relay.ProxyCall) (int, []byte) {
			return g.handle(context.WithValue(ctx, arrivedKey{}, c), call)
		})
		if err != nil {
			c = nil
		}
		next = &followed{url: want, c: c}
	}
	g.follows.Store(next)
	g.followMu.Unlock()
	if next != nil && next.c != nil {
		next.c.Start()
	}
	if was != nil && was.c != nil {
		_ = was.c.Close()
	}
	g.stir()
}

// unfollow hangs up on the followed relay for good, as the group closes.
func (g *Group) unfollow() {
	g.followMu.Lock()
	g.unfollowed = true
	f := g.follows.Load()
	g.followMu.Unlock()
	if f != nil && f.c != nil {
		_ = f.c.Close()
	}
}

// arrivedOn is the relay connection a call came over, the configured one for
// a call that came directly.
func (g *Group) arrivedOn(ctx context.Context) *relay.Client {
	if c, ok := ctx.Value(arrivedKey{}).(*relay.Client); ok && c != nil {
		return c
	}
	return g.client
}
