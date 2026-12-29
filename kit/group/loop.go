package group

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/member"
)

const (
	// tickEvery is how often a group looks after its members unasked.
	tickEvery = 30 * time.Second
	// greetEvery is how often an instance that has not served a call from
	// this one yet is greeted. The greeting pins this instance's key there,
	// so two instances that meet list each other as waiting for approval.
	greetEvery = tickEvery
	// rosterEvery is how often an approved instance is asked for its roster.
	rosterEvery = 10 * time.Minute
	// The sweep's bounds: sweepConcurrency probes at once, each for at most
	// sweepTimeout, the whole sweep within sweepBudget and no more often than
	// sweepMinInterval.
	sweepConcurrency = 32
	sweepTimeout     = 1500 * time.Millisecond
	sweepBudget      = 45 * time.Second
	sweepMinInterval = 3 * time.Minute
	// maxArrivals bounds the members on the network whose arrival is
	// remembered; past it a new one is met on the next tick.
	maxArrivals = 256
)

// run looks after the members until Close: on every tick, and whenever the
// relay says somebody came or went.
func (g *Group) run() {
	t := time.NewTicker(tickEvery)
	defer t.Stop()
	for {
		g.tick(time.Now())
		select {
		case <-g.ctx.Done():
			return
		case <-t.C:
		case <-g.kick:
		}
	}
}

func (g *Group) tick(now time.Time) {
	g.follow()
	g.greet(g.ctx, now)
	g.follow()
	g.punchAll(now)
	g.refresh(g.ctx, now)
	g.syncRosters(g.ctx, now)
	g.maybeSweep(now)
	g.mu.Lock()
	if g.dirty {
		_ = g.saveLocked()
	}
	for id, at := range g.arrived {
		if now.Sub(at) >= addrTTL {
			delete(g.arrived, id)
		}
	}
	g.mu.Unlock()
	// A member on the network ages out of its list without a word.
	g.stir()
}

// greet calls every instance in reach that has not served a call from this
// one yet. It learns where an instance that serves this one takes direct
// calls. A group for the vouched alone, or closed to newcomers, greets
// nobody it does not know, since the greeting would tell a stranger who it
// is. An approved member is greeted again while its Yggdrasil address is
// missing and this instance has a link to use it, once that link is up when
// it asked for this instance's address before, and every servedEvery, as
// each greeting between approved members tells the relay either serves.
func (g *Group) greet(ctx context.Context, now time.Time) {
	g.mu.Lock()
	closed := g.vouchedOnly || !g.closedSince.IsZero()
	g.mu.Unlock()
	wide := g.linked()
	var due []string
	approved := map[string]bool{}
	// A member greeted only to hear the relay it serves keeps the routes
	// known for it, so the greeting changes nothing else.
	meets := map[string]bool{}
	view := g.look(now)
	g.mu.Lock()
	for id, m := range view {
		if m.Kind != member.KindInstance || !m.Online() {
			continue
		}
		stranger := !closed && !g.heard[id] && now.Sub(g.greeted[id]) >= greetEvery
		wideless := wide && m.State == StateApproved && g.wide[id] == "" && now.Sub(g.wideAsked[id]) >= greetEvery
		owed := wide && m.State == StateApproved && g.wideOwed[id]
		served := m.State == StateApproved && now.Sub(g.servedAsked[id]) >= servedEvery
		if !stranger && !wideless && !owed && !served {
			continue
		}
		approved[id] = m.State == StateApproved
		meets[id] = stranger || wideless
		g.greeted[id] = now
		if wideless {
			g.wideAsked[id] = now
		}
		due = append(due, id)
	}
	g.mu.Unlock()
	var in probeIntro
	if wide {
		in.Ygg = g.wideURL()
	}
	bare, _ := json.Marshal(in)
	served := g.selfInfo().ServedRelay
	in.Relay = &served
	told, _ := json.Marshal(in)
	var wg sync.WaitGroup
	for _, id := range due {
		wg.Go(func() {
			ctx, cancel := context.WithTimeout(ctx, callTimeout)
			defer cancel()
			intro := bare
			if approved[id] {
				intro = told
			}
			status, body, err := g.Call(ctx, id, http.MethodGet, helloPath, intro)
			var h hello
			if err != nil || status != http.StatusOK || json.Unmarshal(body, &h) != nil || h.ID != id {
				return
			}
			if meets[id] {
				if !g.confirmedDirect(id, now) {
					g.noteAddress(id, h.URL)
				}
				g.noteWide(id, h.Ygg)
			}
			// A relay changed while the call was out is still news to id.
			g.mu.Lock()
			if g.info.ServedRelay == served {
				g.servedAsked[id] = now
			}
			if in.Ygg != "" {
				delete(g.wideOwed, id)
			}
			g.mu.Unlock()
			g.noteServed(id, h.Relay)
		})
	}
	wg.Wait()
}

// refresh probes every address on record that has not answered for a while,
// which keeps a member reached by address alone in the list and puts an
// address that failed back to use once it answers again.
func (g *Group) refresh(ctx context.Context, now time.Time) {
	g.mu.Lock()
	fresh := map[string]bool{}
	var urls []string
	for _, a := range g.addrs {
		if a.url == "" {
			continue
		}
		urls = append(urls, a.url)
		if now.Sub(a.confirmed) < addrTTL/2 {
			fresh[a.url] = true
		}
	}
	g.mu.Unlock()
	slices.Sort(urls)
	for _, url := range slices.Compact(urls) {
		if fresh[url] {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, sweepTimeout)
		if _, err := g.probe(pctx, url); err != nil {
			g.directFailed(pctx, url)
		}
		cancel()
	}
}

// syncRosters asks every approved instance in reach for its roster, at most
// once every rosterEvery, so one that was away when a device was approved or
// removed catches up. A group for the vouched alone takes no roster.
func (g *Group) syncRosters(ctx context.Context, now time.Time) {
	if g.vouchedOnly {
		return
	}
	for _, id := range g.instancesOnline("") {
		g.mu.Lock()
		due := now.Sub(g.synced[id]) >= rosterEvery
		if due {
			g.synced[id] = now
		}
		g.mu.Unlock()
		if !due {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, callTimeout)
		status, body, err := g.Call(cctx, id, http.MethodGet, rosterPath, nil)
		cancel()
		var r roster
		if err == nil && status == http.StatusOK && json.Unmarshal(body, &r) == nil {
			g.merge(r, id)
		}
	}
}

// maybeSweep starts a sweep of the network in the background when one is due:
// nobody was found by any route yet, or the relay reaches an instance with no
// direct route.
func (g *Group) maybeSweep(now time.Time) {
	if g.lan == nil {
		return
	}
	needed := true
	for _, m := range g.look(now) {
		if m.Direct {
			needed = false
		}
	}
	if !needed && g.client != nil {
		for _, s := range g.client.Siblings() {
			if !s.Client {
				if urls, _ := g.routesTo(s.InstanceID); !slices.ContainsFunc(urls, func(u string) bool { return !isWide(u) }) {
					needed = true
				}
			}
		}
	}
	g.mu.Lock()
	due := needed && now.Sub(g.swept) >= sweepMinInterval
	if due {
		g.swept = now
	}
	g.mu.Unlock()
	if !due || !g.enter() {
		return
	}
	go func() {
		defer g.wg.Done()
		ctx, cancel := context.WithTimeout(g.ctx, sweepBudget)
		defer cancel()
		g.sweepWith(ctx, g.lan.Neighbours(g.directURL()))
	}()
}

// sweepWith probes every candidate address, a bounded number at once.
func (g *Group) sweepWith(ctx context.Context, candidates []string) {
	sem := make(chan struct{}, sweepConcurrency)
	var wg sync.WaitGroup
	for _, addr := range candidates {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return
		}
		wg.Go(func() {
			defer func() { <-sem }()
			pctx, cancel := context.WithTimeout(ctx, sweepTimeout)
			defer cancel()
			_, _ = g.probe(pctx, addr)
		})
	}
	wg.Wait()
}
