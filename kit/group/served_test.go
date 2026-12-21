package group

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/relay"
)

// switchedRelay is a relay that down takes off the air, its members cut off
// and newcomers refused, as an instance does that stops serving one, and up
// brings back.
type switchedRelay struct {
	url string
	off atomic.Bool
	l   *tracking
}

func switchableRelay(t *testing.T) *switchedRelay {
	t.Helper()
	r := &switchedRelay{}
	s := relay.New()
	mux := http.NewServeMux()
	mux.Handle("GET /relay/connect", s)
	mux.HandleFunc("GET /relay/bridge", s.ServeBridge)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if r.off.Load() {
			http.NotFound(w, req)
			return
		}
		mux.ServeHTTP(w, req)
	}))
	r.l = &tracking{Listener: srv.Listener}
	srv.Listener = r.l
	srv.Start()
	t.Cleanup(srv.Close)
	t.Cleanup(r.l.closeAll)
	r.url = srv.URL
	return r
}

func (r *switchedRelay) down() {
	r.off.Store(true)
	r.l.closeAll()
}

func (r *switchedRelay) up() { r.off.Store(false) }

// trio is three instances on the relay at configured, each approved by the
// other two and reachable over the relay alone.
func trio(t *testing.T, s setup) (a, b, c *node) {
	t.Helper()
	s.noListener = true
	a = open(t, "alpha", s)
	b = open(t, "bravo", s)
	c = open(t, "charlie", s)
	for _, pair := range [][2]*node{{a, b}, {a, c}, {b, c}} {
		waitFor(t, pair[0].name+" to see "+pair[1].name, func() bool { m, _ := memberOf(pair[0].g, pair[1].id); return m.Relay })
		meet(t, pair[0], pair[1])
	}
	return a, b, c
}

func serve(n *node, url string) {
	n.g.SetSelf(Self{Name: n.name, Deployment: "container", ServedRelay: url})
}

func following(n *node, url string) func() bool {
	return func() bool {
		got, connected := n.g.Following()
		return got == url && (connected || url == "")
	}
}

func TestAMemberSeesTheRelayAnotherServes(t *testing.T) {
	configured := switchableRelay(t)
	served := switchableRelay(t)
	a, _, s := trio(t, setup{relay: configured.url})
	serve(s, served.url)
	waitFor(t, "alpha to see the relay charlie serves", func() bool {
		m, _ := memberOf(a.g, s.id)
		return m.ServedRelay == served.url
	})
}

func TestMembersCallEachOtherOverTheRelayAnApprovedMemberServes(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode func(url string) setup
	}{
		{"project relay", func(url string) setup { return setup{relay: url, project: true} }},
		{"own relay", func(url string) setup { return setup{relay: url} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			configured := switchableRelay(t)
			served := switchableRelay(t)
			a, b, s := trio(t, tc.mode(configured.url))
			serve(s, served.url)
			waitFor(t, "alpha to follow", following(a, served.url))
			waitFor(t, "bravo to follow", following(b, served.url))
			waitFor(t, "charlie to dial the relay it serves", following(s, served.url))

			configured.down()
			if got := whoami(t, a, b); got != a.id {
				t.Errorf("bravo saw %q over the served relay, want alpha", got)
			}
			if got := whoami(t, b, s); got != b.id {
				t.Errorf("charlie saw %q over the relay it serves, want bravo", got)
			}
		})
	}
}

func TestAStreamCrossesTheRelayAMemberServes(t *testing.T) {
	configured := switchableRelay(t)
	served := switchableRelay(t)
	var streamed atomic.Int32
	a := open(t, "alpha", setup{relay: configured.url, noListener: true})
	b := open(t, "bravo", setup{relay: configured.url, noListener: true, stream: streamRoutes(&streamed)})
	s := open(t, "charlie", setup{relay: configured.url, noListener: true})
	for _, pair := range [][2]*node{{a, b}, {a, s}, {b, s}} {
		waitFor(t, pair[0].name+" to see "+pair[1].name, func() bool { m, _ := memberOf(pair[0].g, pair[1].id); return m.Relay })
		meet(t, pair[0], pair[1])
	}
	serve(s, served.url)
	waitFor(t, "alpha to follow", following(a, served.url))
	waitFor(t, "bravo to follow", following(b, served.url))
	waitFor(t, "alpha to see bravo on the served relay", func() bool {
		on := a.g.relaysTo(b.id)
		return len(on) > 0 && on[0] == a.g.follows.Load().c
	})
	configured.down()

	const size = 1<<20 + 17
	status, got, err := stream(t, a, b, "/backup/"+strconv.Itoa(size))
	if err != nil || status != http.StatusOK || !bytes.Equal(got, backupOf(size)) {
		t.Errorf("a stream over the served relay = %d, %d bytes, %v", status, len(got), err)
	}
}

func TestMembersKeepTheirRelayWhileTheServedOneIsDown(t *testing.T) {
	configured := switchableRelay(t)
	served := switchableRelay(t)
	a, b, s := trio(t, setup{relay: configured.url})
	serve(s, served.url)
	waitFor(t, "alpha to follow", following(a, served.url))
	waitFor(t, "bravo to follow", following(b, served.url))

	served.down()
	if got := whoami(t, a, b); got != a.id {
		t.Errorf("bravo saw %q over the configured relay, want alpha", got)
	}
	served.up()
	waitFor(t, "alpha to dial the served relay again", following(a, served.url))
	waitFor(t, "bravo to dial the served relay again", following(b, served.url))
	configured.down()
	if got := whoami(t, a, b); got != a.id {
		t.Errorf("bravo saw %q over the served relay once it was back, want alpha", got)
	}
}

func TestMembersHangUpOnARelayNobodyServesAnyMore(t *testing.T) {
	configured := switchableRelay(t)
	served := switchableRelay(t)
	a, b, s := trio(t, setup{relay: configured.url})
	serve(s, served.url)
	waitFor(t, "alpha to follow", following(a, served.url))

	serve(s, "")
	waitFor(t, "alpha to hang up", following(a, ""))
	waitFor(t, "bravo to hang up", following(b, ""))
}

func TestMembersHearTheLastWordOfAMemberThatChangesItsRelayQuickly(t *testing.T) {
	configured := switchableRelay(t)
	served := switchableRelay(t)
	a, b, s := trio(t, setup{relay: configured.url})
	for range 20 {
		serve(s, served.url)
		time.Sleep(time.Millisecond)
		serve(s, "")
		time.Sleep(time.Millisecond)
	}
	serve(s, served.url)
	waitFor(t, "alpha to follow", following(a, served.url))
	waitFor(t, "bravo to follow", following(b, served.url))
	for range 20 {
		serve(s, "")
		time.Sleep(time.Millisecond)
		serve(s, served.url)
		time.Sleep(time.Millisecond)
	}
	serve(s, "")
	waitFor(t, "alpha to hang up", following(a, ""))
	waitFor(t, "bravo to hang up", following(b, ""))
}

func TestMembersHangUpWhenTheServingMemberOpensWithoutARelay(t *testing.T) {
	configured := switchableRelay(t)
	served := switchableRelay(t)
	a, b, s := trio(t, setup{relay: configured.url})
	serve(s, served.url)
	waitFor(t, "alpha to follow", following(a, served.url))
	waitFor(t, "bravo to follow", following(b, served.url))

	_ = s.g.Close()
	served.down()
	s.g = openGroup(t, s, setup{relay: configured.url, store: s.store, noListener: true})
	s.current.Store(s.g)
	waitFor(t, "alpha to hang up", following(a, ""))
	waitFor(t, "bravo to hang up", following(b, ""))
}

func TestMembersHangUpOnTheRelayOfAMemberTakenOut(t *testing.T) {
	configured := switchableRelay(t)
	served := switchableRelay(t)
	a, b, s := trio(t, setup{relay: configured.url})
	serve(s, served.url)
	waitFor(t, "alpha to follow", following(a, served.url))
	waitFor(t, "bravo to follow", following(b, served.url))

	if err := a.g.Remove(s.id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "alpha to hang up", following(a, ""))
	waitFor(t, "bravo to hang up as alpha passed the removal on", following(b, ""))
}

func TestAMemberWaitingForApprovalIsNotFollowed(t *testing.T) {
	configured := switchableRelay(t)
	served := switchableRelay(t)
	a := open(t, "alpha", setup{relay: configured.url, noListener: true})
	p := open(t, "papa", setup{relay: configured.url, noListener: true})
	waitFor(t, "alpha to see papa", func() bool { m, _ := memberOf(a.g, p.id); return m.Relay })
	_, _, _ = call(t, p, a, http.MethodGet, "/api/whoami", nil)
	_, _, _ = call(t, a, p, http.MethodGet, "/api/whoami", nil)
	if err := p.g.Approve(a.id); err != nil {
		t.Fatal(err)
	}
	serve(p, served.url)
	waitFor(t, "papa to dial the relay it serves", following(p, served.url))
	time.Sleep(time.Second)
	if got, _ := a.g.Following(); got != "" {
		t.Fatalf("alpha follows %q while papa waits for its approval", got)
	}
	if m, _ := memberOf(a.g, p.id); m.ServedRelay != "" {
		t.Errorf("alpha lists papa as serving %q while it waits for approval", m.ServedRelay)
	}

	if err := a.g.Approve(p.id); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "alpha to follow papa once approved", following(a, served.url))
}

func TestAMemberApprovedByImportIsFollowedAtOnce(t *testing.T) {
	configured := switchableRelay(t)
	served := switchableRelay(t)
	a := open(t, "alpha", setup{relay: configured.url, noListener: true})
	p := open(t, "papa", setup{relay: configured.url, noListener: true})
	waitFor(t, "alpha to see papa", func() bool { m, _ := memberOf(a.g, p.id); return m.Relay })
	_, _, _ = call(t, p, a, http.MethodGet, "/api/whoami", nil)
	_, _, _ = call(t, a, p, http.MethodGet, "/api/whoami", nil)
	if err := p.g.Approve(a.id); err != nil {
		t.Fatal(err)
	}
	serve(p, served.url)
	waitFor(t, "papa to dial the relay it serves", following(p, served.url))
	time.Sleep(time.Second)

	m, _ := memberOf(a.g, p.id)
	m.State = StateApproved
	if err := a.g.Import(Roster{Members: []Member{m}}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "alpha to follow papa once imported", following(a, served.url))
}

// A member that was away while another started serving a relay finds the
// others on its own relay when it comes back, and follows once it heard.
func TestAMemberAwayWhileTheRelayMovedFindsTheOthers(t *testing.T) {
	configured := switchableRelay(t)
	served := switchableRelay(t)
	a, b, s := trio(t, setup{relay: configured.url})
	_ = b.g.Close()
	serve(s, served.url)
	waitFor(t, "alpha to follow", following(a, served.url))

	b.g = openGroup(t, b, setup{relay: configured.url, store: b.store, noListener: true})
	b.current.Store(b.g)
	waitFor(t, "bravo to see alpha", func() bool { m, _ := memberOf(b.g, a.id); return m.Relay })
	if got := whoami(t, b, a); got != b.id {
		t.Errorf("alpha saw %q from bravo on the configured relay, want bravo", got)
	}
	waitFor(t, "bravo to follow", following(b, served.url))
	configured.down()
	if got := whoami(t, b, a); got != b.id {
		t.Errorf("alpha saw %q from bravo over the served relay, want bravo", got)
	}
}

func TestAMemberWhoseOwnRelayIsTheServedOneDialsItOnce(t *testing.T) {
	served := switchableRelay(t)
	a, b, s := trio(t, setup{relay: served.url})
	serve(s, served.url)
	waitFor(t, "alpha to see the relay charlie serves", func() bool {
		m, _ := memberOf(a.g, s.id)
		return m.ServedRelay == served.url
	})
	time.Sleep(500 * time.Millisecond)
	for _, n := range []*node{a, b, s} {
		if got, _ := n.g.Following(); got != "" {
			t.Errorf("%s dials %q a second time", n.name, got)
		}
	}
	if got := whoami(t, a, b); got != a.id {
		t.Errorf("bravo saw %q, want alpha", got)
	}
}
