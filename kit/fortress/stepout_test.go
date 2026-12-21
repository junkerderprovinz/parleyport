package fortress

import (
	"context"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/group"
	"github.com/junkerderprovinz/parleyport/kit/member"
)

// stepOut has a2, paired with a1, step out of the fortress the three share,
// once the pairing followed the fortress.
func stepOut(t *testing.T) (url string, a1, a2, b *node) {
	t.Helper()
	url = relayServer(t)
	a1 = open(t, "alpha", "alpha-1", setup{relay: url})
	a2 = open(t, "alpha", "alpha-2", setup{relay: url})
	b = open(t, "bravo", "bravo-1", setup{relay: url})
	for _, n := range []*node{a1, a2, b} {
		waitFor(t, n.name+" to see everybody", func() bool { return len(n.f.Members()) == 2 })
	}
	meet(t, a1, a2)
	meet(t, a1, b)
	meet(t, a2, b)
	waitFor(t, "the pairing to follow the fortress", func() bool {
		p1, _ := pairedWith(a1.f.Pairing(), a2.id)
		p2, _ := pairedWith(a2.f.Pairing(), a1.id)
		return p1.State == group.StateApproved && p2.State == group.StateApproved && p2.Online()
	})
	if err := a2.f.StepOut(); err != nil {
		t.Fatal(err)
	}
	return url, a1, a2, b
}

func TestAMemberThatStepsOutIsGoneFromTheFortressAndStaysPaired(t *testing.T) {
	url, a1, a2, b := stepOut(t)

	for _, other := range []*node{a1, b} {
		waitFor(t, other.name+" to drop alpha-2", func() bool { _, listed := memberOf(other.f, a2.id); return !listed })
		if !other.f.removedSince(time.Time{}).IsZero() {
			t.Errorf("%s counts alpha-2 stepping out as a removal", other.name)
		}
	}
	p, err := OpenPairing(config(t, a2, setup{relay: url, noListener: true}))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	waitFor(t, "alpha-1 to reach alpha-2 in the pairing", func() bool {
		c, cancel := ctxShort()
		defer cancel()
		status, body, err := a1.f.Pairing().Call(c, a2.id, http.MethodGet, "/api/whoami", nil)
		return err == nil && status == http.StatusOK && string(body) == a1.id
	})
	if a2.removed.Load() > 0 {
		t.Error("alpha-2 heard it was removed when it stepped out")
	}
}

func TestAnInstanceThatSteppedOutStaysOutWhenItOpensAgain(t *testing.T) {
	_, _, a2, _ := stepOut(t)

	if out, err := SteppedOut(a2.store); err != nil || !out {
		t.Errorf("SteppedOut = %v, %v, want true", out, err)
	}
	if _, err := Open(config(t, a2, setup{})); !errors.Is(err, ErrSteppedOut) {
		t.Errorf("Open after stepping out = %v, want ErrSteppedOut", err)
	}
}

func TestAMemberThatRejoinsIsBackWithoutNewWords(t *testing.T) {
	url, a1, a2, b := stepOut(t)
	for _, other := range []*node{a1, b} {
		waitFor(t, other.name+" to drop alpha-2", func() bool { _, listed := memberOf(other.f, a2.id); return !listed })
	}
	// Calls are sealed with the second they leave in, and one sealed in the
	// second of stepping out could be from before it.
	time.Sleep(time.Second)

	if err := Rejoin(a2.store); err != nil {
		t.Fatal(err)
	}
	if out, err := SteppedOut(a2.store); err != nil || out {
		t.Errorf("SteppedOut after Rejoin = %v, %v, want false", out, err)
	}
	a2.f = reopen(t, a2, setup{relay: url})
	for _, other := range []*node{a1, b} {
		waitFor(t, other.name+" to list alpha-2 again", func() bool {
			m, listed := memberOf(other.f, a2.id)
			return listed && m.State == group.StateApproved && m.App.ID == "alpha"
		})
	}
	if a2.removed.Load() > 0 {
		t.Error("alpha-2 heard it was removed on rejoining")
	}
}

func TestAMemberThatSteppedOutCanStillBeTakenOut(t *testing.T) {
	_, a1, a2, b := stepOut(t)
	waitFor(t, "alpha-1 to drop alpha-2", func() bool { _, listed := memberOf(a1.f, a2.id); return !listed })

	if err := a1.f.Remove(a2.id); err != nil {
		t.Fatal(err)
	}
	if _, paired := pairedWith(a1.f.Pairing(), a2.id); paired {
		t.Error("alpha-1 still pairs alpha-2 after taking it out")
	}
	waitFor(t, "bravo to hear of the removal", func() bool { _, gone := b.f.group.Roster().Removed[a2.id]; return gone })
}

func TestAPluginThatStepsOutStaysOutUntilItJoinsOrRejoins(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "fortress")
	m := Membership{App: "alpha", Device: "cellar", Relay: "off"}
	if err := Join(dir, testSecret, m); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	f, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.StepOut(); err != nil {
		t.Fatal(err)
	}
	if cfg, err = Load(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(cfg); !errors.Is(err, ErrSteppedOut) {
		t.Fatalf("Open after stepping out = %v, want ErrSteppedOut", err)
	}

	if err := Join(dir, testSecret, m); err != nil {
		t.Fatalf("joining again after stepping out: %v", err)
	}
	if out, err := SteppedOut(cfg.Store); err != nil || out {
		t.Errorf("SteppedOut after joining again = %v, %v, want false", out, err)
	}
	again, err := Load(dir)
	if err != nil || again.Identity.ID() != cfg.Identity.ID() {
		t.Errorf("joining again made member %s, %v, want %s", again.Identity.ID(), err, cfg.Identity.ID())
	}
}

func TestAnAppPairedOnItsOwnPhraseIsInTheFortressOnTheSameWords(t *testing.T) {
	url := relayServer(t)
	a1 := &node{name: "alpha-1", app: "alpha", id: identity(t, "alpha-1").ID(), store: &memStore{}, pairStore: &memStore{}}
	a2 := &node{name: "alpha-2", app: "alpha", id: identity(t, "alpha-2").ID(), store: &memStore{}, pairStore: &memStore{}}
	var own []*group.Group
	for _, n := range []*node{a1, a2} {
		g, err := group.Open(group.Config{
			Domain: "alpha", Secret: testSecret, JoinByPhrase: true, Identity: identity(t, n.name),
			Self: group.Self{Name: n.name, Deployment: "container"}, Relay: group.RelayOwn, RelayURL: url,
			Store: n.pairStore, Kinds: []member.Kind{member.KindInstance},
		}, appRoutes())
		if err != nil {
			t.Fatal(err)
		}
		own = append(own, g)
	}
	waitFor(t, "the two to pair on their own phrase", func() bool {
		c, cancel := ctxShort()
		defer cancel()
		_, _, err := own[0].Call(c, a2.id, http.MethodGet, "/api/whoami", nil)
		p, _ := pairedWith(own[1], a1.id)
		return err == nil && p.State == group.StateApproved
	})
	for _, g := range own {
		if err := g.Close(); err != nil {
			t.Fatal(err)
		}
	}

	for _, n := range []*node{a1, a2} {
		n.f = reopen(t, n, setup{relay: url, noListener: true})
	}
	meet(t, a1, a2)
	for _, pair := range [][2]*node{{a1, a2}, {a2, a1}} {
		if p, _ := pairedWith(pair[0].f.Pairing(), pair[1].id); p.State != group.StateApproved {
			t.Errorf("%s pairs %s as %+v in the fortress, want it approved as before", pair[0].name, pair[1].name, p)
		}
	}
}

func ctxShort() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 2*time.Second)
}

// An instance that was out and follows its group into a new fortress stays out
// there without opening it first.
func TestAnInstanceMarkedOutBeforeItOpensStaysOut(t *testing.T) {
	a := open(t, "alpha", "alpha-1", setup{})
	if err := a.f.Close(); err != nil {
		t.Fatal(err)
	}
	store := &memStore{}
	if err := MarkOut(store); err != nil {
		t.Fatal(err)
	}
	if out, err := SteppedOut(store); err != nil || !out {
		t.Errorf("SteppedOut = %v, %v, want true", out, err)
	}
	cfg := config(t, a, setup{})
	cfg.Store = store
	if _, err := Open(cfg); !errors.Is(err, ErrSteppedOut) {
		t.Fatalf("Open after MarkOut = %v, want ErrSteppedOut", err)
	}
	if err := Rejoin(store); err != nil {
		t.Fatal(err)
	}
	f, err := Open(cfg)
	if err != nil {
		t.Fatalf("Open after Rejoin: %v", err)
	}
	_ = f.Close()
}
