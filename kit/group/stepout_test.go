package group

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"
	"time"
)

func TestAMemberThatStepsOutIsListedOutAndKeepsItsPlace(t *testing.T) {
	n := onRelay(t, "alpha", "bravo", "charlie")
	a, b, c := n[0], n[1], n[2]
	meet(t, a, b)
	meet(t, a, c)
	meet(t, b, c)

	b.g.StepOut()
	if err := b.g.Close(); err != nil {
		t.Fatal(err)
	}
	for _, other := range []*node{a, c} {
		got, listed := memberOf(other.g, b.id)
		if !listed || !got.Out || got.State != StateApproved {
			t.Errorf("%s lists bravo as %+v (listed %v), want it approved and out", other.name, got, listed)
		}
		r := other.g.Roster()
		if _, gone := r.Removed[b.id]; gone {
			t.Errorf("%s counts bravo stepping out as a removal", other.name)
		}
		if _, gone := r.Left[b.id]; gone {
			t.Errorf("%s counts bravo stepping out as leaving", other.name)
		}
	}
	if b.removed.Load() > 0 {
		t.Error("bravo heard it was removed when it stepped out")
	}
}

func TestAMemberThatSteppedOutIsBackWithItsNextCall(t *testing.T) {
	url := relayServer(t)
	a := open(t, "alpha", setup{relay: url})
	b := open(t, "bravo", setup{relay: url})
	waitFor(t, "both on the relay", func() bool { return len(a.g.Members()) == 1 && len(b.g.Members()) == 1 })
	meet(t, a, b)
	b.g.StepOut()
	waitFor(t, "alpha to list bravo out", func() bool { m, _ := memberOf(a.g, b.id); return m.Out })
	if err := b.g.Close(); err != nil {
		t.Fatal(err)
	}
	// Calls are sealed with the second they leave in, and one sealed in the
	// second of stepping out could be from before it.
	time.Sleep(time.Second)

	b.g = openGroup(t, b, setup{relay: url, store: b.store})
	b.current.Store(b.g)
	if status, body, err := call(t, b, a, http.MethodGet, "/api/whoami", nil); err != nil || status != http.StatusOK {
		t.Fatalf("alpha answered bravo %d %s %v, want it served", status, body, err)
	}
	if m, _ := memberOf(a.g, b.id); m.Out || m.State != StateApproved {
		t.Errorf("alpha lists bravo as %+v after it called again, want it approved and back", m)
	}
	if b.removed.Load() > 0 {
		t.Error("bravo heard it was removed on coming back")
	}
}

func TestAMemberAwayWhileAnotherSteppedOutHearsItFromTheRoster(t *testing.T) {
	url := relayServer(t)
	a := open(t, "alpha", setup{relay: url})
	b := open(t, "bravo", setup{relay: url})
	c := open(t, "charlie", setup{relay: url})
	waitFor(t, "all three on the relay", func() bool {
		return len(a.g.Members()) == 2 && len(b.g.Members()) == 2 && len(c.g.Members()) == 2
	})
	meet(t, a, b)
	meet(t, a, c)
	meet(t, b, c)
	if err := c.g.Close(); err != nil {
		t.Fatal(err)
	}
	b.g.StepOut()
	waitFor(t, "alpha to list bravo out", func() bool { m, _ := memberOf(a.g, b.id); return m.Out })
	if err := b.g.Close(); err != nil {
		t.Fatal(err)
	}

	back := open(t, "charlie", setup{relay: url, store: c.store})
	waitFor(t, "charlie to list bravo out", func() bool { m, _ := memberOf(back.g, b.id); return m.Out })
	if m, _ := memberOf(back.g, b.id); m.State != StateApproved {
		t.Errorf("charlie lists bravo as %+v, want it approved", m)
	}
}

func TestOnlyAMemberItselfStepsOut(t *testing.T) {
	n := onRelay(t, "alpha", "bravo", "charlie")
	a, b, c := n[0], n[1], n[2]
	meet(t, a, b)
	meet(t, a, c)

	body := []byte(`{"op":"out","id":"` + b.id + `","at":` + strconv.FormatInt(time.Now().Unix(), 10) + `}`)
	_, _, _ = call(t, c, a, http.MethodPost, decisionPath, body)
	if got, _ := memberOf(a.g, b.id); got.Out {
		t.Error("alpha lists bravo out after charlie said so")
	}
}

func TestARosterCannotSayAnotherMemberSteppedOut(t *testing.T) {
	n := onRelay(t, "alpha", "bravo")
	a, b := n[0], n[1]
	meet(t, a, b)
	at := time.Now()
	for name, r := range map[string]roster{
		"unsigned": {Out: map[string]time.Time{b.id: at}},
		"forged":   {Out: map[string]time.Time{b.id: at}, OutSig: map[string][]byte{b.id: make([]byte, 64)}},
	} {
		a.g.merge(r, b.id)
		if got, _ := memberOf(a.g, b.id); got.Out {
			t.Errorf("%s: alpha lists bravo out after a roster said so", name)
		}
	}
}

func TestAnOlderRosterDoesNotPutAMemberThatCameBackOutAgain(t *testing.T) {
	url := relayServer(t)
	a := open(t, "alpha", setup{relay: url})
	b := open(t, "bravo", setup{relay: url})
	waitFor(t, "both on the relay", func() bool { return len(a.g.Members()) == 1 && len(b.g.Members()) == 1 })
	meet(t, a, b)
	b.g.StepOut()
	waitFor(t, "alpha to list bravo out", func() bool { m, _ := memberOf(a.g, b.id); return m.Out })
	stale := a.g.roster()
	if err := b.g.Close(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second)
	b.g = openGroup(t, b, setup{relay: url, store: b.store})
	b.current.Store(b.g)
	_, _, _ = call(t, b, a, http.MethodGet, "/api/whoami", nil)

	a.g.merge(stale, a.id)
	if m, _ := memberOf(a.g, b.id); m.Out {
		t.Error("alpha lists bravo out again after an older roster said it stepped out")
	}
}

func TestAMemberStaysOutWhenItsWordOfSteppingOutArrivesTwice(t *testing.T) {
	n := onRelay(t, "alpha", "bravo")
	a, b := n[0], n[1]
	meet(t, a, b)
	// A greeting of its own in between would bring bravo back.
	b.g.steppedOut.Store(true)
	at := time.Now().Unix()
	body, err := json.Marshal(decision{Op: opOut, ID: b.id, At: at, Sig: b.g.identity.Sign(b.g.outMessage(b.id, at))})
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = call(t, b, a, http.MethodPost, decisionPath, body)
	time.Sleep(time.Until(time.Unix(at+1, 0)))
	_, _, _ = call(t, b, a, http.MethodPost, decisionPath, body)
	if m, _ := memberOf(a.g, b.id); !m.Out {
		t.Errorf("alpha lists bravo as %+v after hearing twice that it stepped out, want it out", m)
	}
}

func TestAMemberThatStepsOutCallsNobodyAnymore(t *testing.T) {
	n := onRelay(t, "alpha", "bravo")
	a, b := n[0], n[1]
	meet(t, a, b)
	b.g.StepOut()
	waitFor(t, "alpha to list bravo out", func() bool { m, _ := memberOf(a.g, b.id); return m.Out })
	time.Sleep(time.Second)
	if status, body, err := call(t, b, a, http.MethodGet, "/api/whoami", nil); err == nil {
		t.Errorf("alpha answered bravo %d %s after it stepped out, want no call to go out", status, body)
	}
	if m, _ := memberOf(a.g, b.id); !m.Out {
		t.Errorf("alpha lists bravo as %+v, want it still out", m)
	}
}
