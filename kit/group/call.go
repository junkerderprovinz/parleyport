package group

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/relay"
)

const (
	// addrTTL is how long an address that answered keeps counting as direct.
	// It is close to how long a silent announce lingers, so both ways to be
	// "on this network" age out on a similar clock.
	addrTTL = 5 * time.Minute
	// directRetry is how long a call leaves a direct address alone after it
	// failed there, as long as the relay reaches the member instead. Without
	// it every call to a member behind a dead address would wait out the dial
	// before the relay got its turn. The refresh keeps probing the address and
	// puts it back to use as soon as it answers.
	directRetry = addrTTL
	// awaitWindow is how long an answer saying "waits for approval" stands.
	awaitWindow = 2 * time.Minute
	// reconnectSettle is how long a call keeps trying a member that is off
	// the relay for the moment it or this instance takes to reconnect, and
	// reconnectRetry how far apart the tries are.
	reconnectSettle = 3 * time.Second
	reconnectRetry  = 100 * time.Millisecond
)

// remoteAddr is a member's direct address as far as this instance knows it:
// confirmed when the member answered there, only noted when the member named
// it, which is no proof it works.
type remoteAddr struct {
	url        string
	name       string
	deployment string
	confirmed  time.Time
	noted      time.Time
}

// Call asks member id and returns its answer: the status and body its app
// gave, once the key id is made from signed it.
//
// A member on this network is asked directly first, then at an address a
// sweep or the member itself named, then over the relay. The routes are
// tried one after another rather than raced, since a call can change
// something and must not arrive twice. For the same reason a call that went
// out in full at an address and got no answer there takes no other route
// unless it is GET or HEAD. An error means no answer came, or
// that the answer came from a member not approved here: then it is a
// *relay.UntrustedAnswer, which the caller may read only for what cannot
// hurt it, such as that this instance waits for approval there.
//
// A member that just left the relay, or that this instance cannot see
// because its own connection just came or went, is tried again for a few
// seconds, since a reconnect takes it away for a moment. A call that may
// have reached the member is made again only as GET or HEAD, which change
// nothing, and an answer, however bad, is never tried again.
func (g *Group) Call(ctx context.Context, id, method, path string, body []byte) (int, []byte, error) {
	return g.callOn(ctx, nil, id, method, path, body)
}

// callOn is Call, over the relay connection via alone when via is set.
func (g *Group) callOn(ctx context.Context, via *relay.Client, id, method, path string, body []byte) (int, []byte, error) {
	if len(body) > MaxCallBytes {
		return 0, nil, ErrTooLarge
	}
	// The settle time counts from the first failure, since a call can wait
	// long on a connection the member already lost and learns so only once
	// the member is back.
	var until time.Time
	for {
		status, out, err := g.callOnce(ctx, via, id, method, path, body)
		if err == nil || !g.mayRepeat(id, method, err) {
			return status, out, err
		}
		if until.IsZero() {
			until = time.Now().Add(reconnectSettle)
		} else if time.Now().After(until) {
			return status, out, err
		}
		select {
		case <-ctx.Done():
			return status, out, err
		case <-time.After(reconnectRetry):
		}
	}
}

// mayRepeat reports whether a call that failed with err may be made again:
// id was between two connections, and the call either never reached it or
// changes nothing there.
func (g *Group) mayRepeat(id, method string, err error) bool {
	returning := slices.ContainsFunc(g.relays(), func(c *relay.Client) bool { return c.MayReturn(id, reconnectSettle) })
	switch {
	case errors.Is(err, relay.ErrAway):
		return true
	case errors.Is(err, errNoRoute), errors.Is(err, errNoGroup), errors.As(err, new(unsentError)):
		return returning
	case errors.Is(err, relay.ErrCutOff):
		return repeatable(method)
	case errors.Is(err, ErrUnreachable):
		return returning && repeatable(method)
	}
	return false
}

// repeatable reports whether a call with method may reach a member twice
// without harm, as HTTP has it. Every call that changes something goes as
// POST.
func repeatable(method string) bool {
	return method == http.MethodGet || method == http.MethodHead
}

// errNoRoute is ErrUnreachable for a call that found no way to the member
// and so never went out.
var errNoRoute = fmt.Errorf("%w", ErrUnreachable)

func (g *Group) callOnce(ctx context.Context, via *relay.Client, id, method, path string, body []byte) (int, []byte, error) {
	var urls []string
	relays := []*relay.Client{via}
	if via == nil {
		urls, _ = g.routesTo(id)
		relays = g.relaysTo(id)
	}
	relayed := len(relays) > 0
	if len(urls) == 0 && !relayed {
		return 0, nil, errNoRoute
	}
	call := relay.ProxyCall{Method: method, Path: path, Body: body}
	dctx, cancel := directContext(ctx, relayed)
	defer cancel()
	var directErr error
	for _, u := range urls {
		if relayed && g.down(u, time.Now()) {
			continue
		}
		res, err := g.callDirect(dctx, u, id, call)
		if err != nil {
			g.directFailed(ctx, u)
			var sent sentError
			if errors.As(err, &sent) && !repeatable(method) {
				return 0, nil, err
			}
			directErr = err
			continue
		}
		g.confirm(id, u, "", "", time.Now())
		if !g.trustsAnswer(id, res.Key) {
			err = &relay.UntrustedAnswer{Target: id, Status: res.Status, Body: res.Body}
		} else {
			g.noteRemoval(path, res.Status, res.Body)
		}
		g.noteAnswer(id, res.Status, res.Body, time.Now())
		return res.Status, res.Body, err
	}
	if !relayed {
		return 0, nil, directErr
	}
	var out []byte
	var status int
	var err error
	for _, c := range relays {
		if g.silent(path) {
			return 0, nil, errSteppedOut
		}
		out, status, err = c.Proxy(ctx, id, method, path, body)
		if err == nil || !nextRelay(ctx, method, err) {
			break
		}
	}
	var untrusted *relay.UntrustedAnswer
	switch {
	case err == nil:
		g.noteRemoval(path, status, out)
		g.noteAnswer(id, status, out, time.Now())
	case errors.As(err, &untrusted):
		g.noteAnswer(id, untrusted.Status, untrusted.Body, time.Now())
	}
	return status, out, err
}

// nextRelay reports whether a call that failed on one relay with err may be
// made on the next: it never reached the member there, or it changes nothing.
func nextRelay(ctx context.Context, method string, err error) bool {
	if ctx.Err() != nil || errors.As(err, new(*relay.UntrustedAnswer)) {
		return false
	}
	return errors.Is(err, relay.ErrAway) || repeatable(method)
}

// routesTo is every direct address of id, the announced one first and the one
// on Yggdrasil last, and whether a relay reaches it.
func (g *Group) routesTo(id string) ([]string, bool) {
	var urls []string
	if g.lan != nil {
		for _, p := range g.lan.Members() {
			if p.ID == id {
				urls = append(urls, p.URL)
			}
		}
	}
	relayed := len(g.relaysTo(id)) > 0
	g.mu.Lock()
	if a := g.addrs[id]; a != nil && a.url != "" && (len(urls) == 0 || urls[0] != a.url) {
		urls = append(urls, a.url)
	}
	wide := g.wide[id]
	g.mu.Unlock()
	if wide != "" && g.linked() {
		urls = append(urls, wide)
	}
	return urls, relayed
}

// directContext bounds the direct attempts of one call. A member on the relay
// as well keeps half of the call's time for the relay, so an address that
// accepts and never answers cannot use up the fallback.
func directContext(ctx context.Context, relayed bool) (context.Context, context.CancelFunc) {
	budget := callTimeout
	if deadline, ok := ctx.Deadline(); ok {
		budget = min(budget, time.Until(deadline))
	}
	if relayed {
		budget /= 2
	}
	return context.WithTimeout(ctx, budget)
}

// noteAnswer records whether member id said that this instance waits for its
// approval there, and whether it served a call from this one at all.
func (g *Group) noteAnswer(id string, status int, body []byte, now time.Time) {
	defer g.stir()
	g.mu.Lock()
	defer g.mu.Unlock()
	if status == http.StatusForbidden && bytes.Contains(body, []byte(`"memberPending"`)) {
		g.awaiting[id] = now
		delete(g.strangerTo, id)
	} else {
		delete(g.awaiting, id)
	}
	if status >= 200 && status < 300 {
		if !g.heard[id] && g.wide[id] == "" && g.linked() {
			// Once a member serves this one, it tells its Yggdrasil address.
			delete(g.wideAsked, id)
			select {
			case g.kick <- struct{}{}:
			default:
			}
		}
		g.heard[id] = true
		delete(g.strangerTo, id)
	}
	if status == http.StatusForbidden && bytes.Contains(body, []byte(`"`+ClosedUntilNewPhrase+`"`)) {
		g.shutOut = now
	}
	if status == http.StatusForbidden && (bytes.Contains(body, []byte(`"groupClosed"`)) || bytes.Contains(body, []byte(`"`+ClosedUntilNewPhrase+`"`))) {
		g.strangerTo[id] = time.Time{}
		if _, ok := g.st.Members[id]; ok {
			delete(g.st.Members, id)
			g.dirty = true
		}
	}
}

// noteRemoval takes an approved instance's word that this one was removed
// while it was away, when the decision itself never reached it. Only the
// group's own routes count, since an app's answer may say anything.
func (g *Group) noteRemoval(path string, status int, body []byte) {
	if status == http.StatusGone && strings.HasPrefix(path, internalPrefix) && bytes.Equal(body, removedRefusal.body) {
		g.heardRemoved()
	}
}

// noteAddress records url as where id might take direct calls, without taking
// it as reachable yet.
func (g *Group) noteAddress(id, url string) {
	url = strings.TrimSpace(url)
	if id == g.self || url == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.addrs[id]
	if a == nil {
		a = &remoteAddr{}
		g.addrs[id] = a
	}
	if a.url != url {
		a.url, a.confirmed = url, time.Time{}
	}
	a.noted = time.Now()
}

// confirm records that id answered a direct call at url at now. An empty name
// or deployment leaves what is known.
func (g *Group) confirm(id, url, name, deployment string, now time.Time) {
	if id == g.self {
		return
	}
	if isWide(url) {
		// The address on Yggdrasil stays beside the one on the network.
		g.mu.Lock()
		delete(g.failed, url)
		g.mu.Unlock()
		return
	}
	// Only an address the group would dial when it is named is kept for the
	// next start, which dials it unasked.
	_, keep := g.nearby(url)
	defer g.stir()
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.addrs[id]
	if a == nil {
		a = &remoteAddr{}
		g.addrs[id] = a
	}
	a.url = url
	if name != "" {
		a.name = relay.ClipName(name)
	}
	if deployment != "" {
		a.deployment = relay.ClipName(deployment)
	}
	a.confirmed, a.noted = now, now
	delete(g.failed, url)
	if rec, ok := g.st.Members[id]; ok && keep && rec.Direct != url {
		rec.Direct = url
		g.st.Members[id] = rec
		g.dirty = true
	}
}

// directFailed records that a call to url got no answer. A call whose caller
// gave up says nothing about the address.
func (g *Group) directFailed(ctx context.Context, url string) {
	if ctx.Err() != nil {
		return
	}
	defer g.stir()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.failed[url] = time.Now()
}

func (g *Group) down(url string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.downLocked(url, now)
}

func (g *Group) downLocked(url string, now time.Time) bool {
	at, ok := g.failed[url]
	return ok && now.Sub(at) < directRetry
}

func (g *Group) confirmedLocked(a *remoteAddr, now time.Time) bool {
	return !a.confirmed.IsZero() && now.Sub(a.confirmed) < addrTTL && !g.downLocked(a.url, now)
}

func (g *Group) confirmedDirect(id string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.addrs[id]
	return a != nil && g.confirmedLocked(a, now)
}
