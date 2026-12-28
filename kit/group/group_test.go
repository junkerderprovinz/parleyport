package group

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/keys"
	"github.com/junkerderprovinz/parleyport/kit/lan"
	"github.com/junkerderprovinz/parleyport/kit/member"
	"github.com/junkerderprovinz/parleyport/kit/relay"
)

func TestOpenRefusesAnIncompleteConfig(t *testing.T) {
	phone, err := member.NewIdentity(member.KindMobile)
	if err != nil {
		t.Fatal(err)
	}
	good := func() Config {
		return Config{Domain: testDomain, Secret: testSecret, Identity: identity(t, "alpha"), Store: &memStore{}, Relay: RelayOff}
	}
	for name, change := range map[string]func(*Config){
		"no domain":      func(c *Config) { c.Domain = "" },
		"no secret":      func(c *Config) { c.Secret = nil },
		"half the keys":  func(c *Config) { c.Secret, c.Keys = nil, keys.Set{Group: testDomain.GroupKey(testSecret)} },
		"no identity":    func(c *Config) { c.Identity = member.Identity{} },
		"a phone":        func(c *Config) { c.Identity = phone },
		"no store":       func(c *Config) { c.Store = nil },
		"unknown relay":  func(c *Config) { c.Relay = "elsewhere" },
		"own relay, bad": func(c *Config) { c.Relay, c.RelayURL = RelayOwn, "ftp://relay" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := good()
			change(&cfg)
			if g, err := Open(cfg, appRoutes()); err == nil {
				_ = g.Close()
				t.Fatal("Open took it")
			}
		})
	}
	g, err := Open(good(), appRoutes())
	if err != nil {
		t.Fatalf("a complete config: %v", err)
	}
	_ = g.Close()
}

func TestADamagedStoreIsAnError(t *testing.T) {
	cfg := Config{Domain: testDomain, Secret: testSecret, Identity: identity(t, "alpha"), Relay: RelayOff,
		Store: &memStore{data: []byte("{not json")}}
	if g, err := Open(cfg, appRoutes()); err == nil {
		_ = g.Close()
		t.Fatal("Open started over on a store it could not read, which forgets every removal")
	}
}

// multicast skips a test on a host that cannot join a multicast group.
func multicast(t *testing.T) {
	t.Helper()
	c, err := net.ListenMulticastUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(239, 255, 77, 251), Port: int(freePort(t))})
	if err != nil {
		t.Skipf("this host cannot join a multicast group: %v", err)
	}
	_ = c.Close()
}

func TestTwoInstancesOnOneNetworkFindEachOther(t *testing.T) {
	multicast(t)
	port := freePort(t)
	la, lb := lanService(t, port), lanService(t, port)
	la.Start()
	lb.Start()
	a := open(t, "alpha", setup{lan: la})
	b := open(t, "bravo", setup{lan: lb})

	waitFor(t, "both to see each other on the network", func() bool {
		ma, okA := memberOf(a.g, b.id)
		mb, okB := memberOf(b.g, a.id)
		return okA && okB && ma.Direct && mb.Direct
	})
	got, _ := memberOf(a.g, b.id)
	if got.Name != "bravo" || got.Relay || got.Kind != member.KindInstance || got.Deployment != "container" {
		t.Errorf("alpha lists %+v, want bravo on the network only", got)
	}

	meet(t, a, b)
	if id := whoami(t, a, b); id != a.id {
		t.Errorf("bravo's app saw caller %q, want alpha", id)
	}
	if id := whoami(t, b, a); id != b.id {
		t.Errorf("alpha's app saw caller %q, want bravo", id)
	}
}

func TestInstancesMeetOverTheRelay(t *testing.T) {
	url := relayServer(t)
	a := open(t, "alpha", setup{relay: url})
	b := open(t, "bravo", setup{relay: url})

	waitFor(t, "both on the relay", func() bool {
		_, okA := memberOf(a.g, b.id)
		_, okB := memberOf(b.g, a.id)
		return okA && okB && a.g.RelayConnected()
	})
	got, _ := memberOf(a.g, b.id)
	if !got.Relay || got.Direct || got.Name != "bravo" {
		t.Errorf("alpha lists %+v, want bravo on the relay only", got)
	}
	meet(t, a, b)
	if id := whoami(t, a, b); id != a.id {
		t.Errorf("bravo's app saw caller %q, want alpha", id)
	}
}

func TestARenamedInstanceIsSeenUnderItsNewName(t *testing.T) {
	n := onRelay(t, "alpha", "bravo")
	a, b := n[0], n[1]
	meet(t, a, b)

	a.g.SetSelf(Self{Name: "Cellar", Deployment: "server", DirectURL: a.srv.URL})
	waitFor(t, "bravo to list alpha under its new name", func() bool {
		m, _ := memberOf(b.g, a.id)
		return m.Name == "Cellar" && m.Deployment == "server" && m.Relay
	})
	status, body, err := call(t, b, a, http.MethodGet, helloPath, nil)
	var h hello
	if err != nil || status != http.StatusOK || json.Unmarshal(body, &h) != nil || h.Name != "Cellar" {
		t.Errorf("alpha's hello = %d %s %v, want the new name", status, body, err)
	}
}

func TestTheHelloNamesTheWideAddressAndTheNetworkTheNearOne(t *testing.T) {
	url := relayServer(t)
	la := lan.New(lan.Config{})
	t.Cleanup(func() { _ = la.Close() })
	a := open(t, "alpha", setup{relay: url, lan: la})
	b := open(t, "bravo", setup{relay: url})
	meet(t, a, b)

	const wide = "http://[200:1234::1]:8423"
	a.g.SetSelf(Self{Name: "alpha", Deployment: "desktop", DirectURL: a.srv.URL, WideURL: wide})
	status, body, err := call(t, b, a, http.MethodGet, helloPath, nil)
	var h hello
	if err != nil || status != http.StatusOK || json.Unmarshal(body, &h) != nil || h.URL != wide {
		t.Errorf("alpha's hello = %d %s %v, want the wide address", status, body, err)
	}
	if got := a.g.directURL(); got != a.srv.URL {
		t.Errorf("address on the network = %s, want the near one", got)
	}
}

func TestACallFallsBackToTheRelay(t *testing.T) {
	url := relayServer(t)
	la := lan.New(lan.Config{})
	t.Cleanup(func() { _ = la.Close() })
	a := open(t, "alpha", setup{relay: url, lan: la})
	b := open(t, "bravo", setup{relay: url})
	waitFor(t, "alpha to see bravo on the relay", func() bool { _, ok := memberOf(a.g, b.id); return ok })
	meet(t, a, b)

	// bravo announces an address on alpha's network that nothing answers on.
	dead := httpDeadAddress(t)
	la.Observe(tagged(a.g, lan.Peer{ID: b.id, Name: "bravo", URL: dead}))
	if m, _ := memberOf(a.g, b.id); !m.Direct {
		t.Fatalf("alpha lists %+v, want bravo on the network before the first call", m)
	}

	if id := whoami(t, a, b); id != a.id {
		t.Errorf("bravo's app saw caller %q, want alpha", id)
	}
	if m, _ := memberOf(a.g, b.id); m.Direct || !m.Relay {
		t.Errorf("alpha lists %+v after the direct call failed, want bravo on the relay only", m)
	}
}

// An address that takes a call in full and loses the answer may have had it
// served there. Only a call that changes nothing goes over the relay after
// that.
func TestACallLostAfterItWentOutDirectlyFallsBackOnlyIfItChangesNothing(t *testing.T) {
	for _, tc := range []struct {
		method string
		want   int32
	}{
		{http.MethodPost, 1},
		{http.MethodGet, 2},
	} {
		t.Run(tc.method, func(t *testing.T) {
			var served atomic.Int32
			app := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				served.Add(1)
				w.WriteHeader(http.StatusNoContent)
			})
			url := relayServer(t)
			la := lan.New(lan.Config{})
			t.Cleanup(func() { _ = la.Close() })
			a := open(t, "alpha", setup{relay: url, lan: la})
			b := open(t, "bravo", setup{relay: url, app: app})
			waitFor(t, "alpha to see bravo on the relay", func() bool { _, ok := memberOf(a.g, b.id); return ok })
			meet(t, a, b)

			lossy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b.current.Load().DirectHandler().ServeHTTP(httptest.NewRecorder(), r)
				panic(http.ErrAbortHandler)
			}))
			t.Cleanup(lossy.Close)
			la.Observe(tagged(a.g, lan.Peer{ID: b.id, Name: "bravo", URL: lossy.URL}))

			status, _, err := call(t, a, b, tc.method, "/api/job", nil)
			if got := served.Load(); got != tc.want {
				t.Errorf("bravo served the %s %d times, want %d", tc.method, got, tc.want)
			}
			switch {
			case tc.want == 1 && !errors.Is(err, ErrUnreachable):
				t.Errorf("call = %d %v, want ErrUnreachable", status, err)
			case tc.want == 2 && (err != nil || status != http.StatusNoContent):
				t.Errorf("call = %d %v, want 204 over the relay", status, err)
			}
		})
	}
}

func TestACallToNobodyFails(t *testing.T) {
	a := open(t, "alpha", setup{})
	_, _, err := a.g.Call(context.Background(), identity(t, "nobody").ID(), http.MethodGet, "/api/whoami", nil)
	if !errors.Is(err, ErrUnreachable) {
		t.Errorf("err = %v, want ErrUnreachable", err)
	}
}

func TestACallTooLargeIsRefusedBeforeItLeaves(t *testing.T) {
	url := relayServer(t)
	a := open(t, "alpha", setup{relay: url})
	b := open(t, "bravo", setup{relay: url})
	waitFor(t, "alpha to see bravo", func() bool { _, ok := memberOf(a.g, b.id); return ok })
	_, _, err := call(t, a, b, http.MethodPost, "/api/echo", make([]byte, MaxCallBytes+1))
	if err == nil {
		t.Fatal("a call over MaxCallBytes went out")
	}
}

func TestTheAppsAnswerTravelsBack(t *testing.T) {
	url := relayServer(t)
	a := open(t, "alpha", setup{relay: url})
	b := open(t, "bravo", setup{relay: url})
	waitFor(t, "alpha to see bravo", func() bool { _, ok := memberOf(a.g, b.id); return ok })
	meet(t, a, b)

	status, body, err := call(t, a, b, http.MethodPost, "/api/echo", []byte(`{"x":1}`))
	if err != nil || status != http.StatusOK || string(body) != `{"x":1}` {
		t.Errorf("echo = %d %q %v", status, body, err)
	}
	status, _, err = call(t, a, b, http.MethodGet, "/api/missing", nil)
	if err != nil || status != http.StatusNotFound {
		t.Errorf("a missing route = %d %v, want the app's 404", status, err)
	}
	status, _, err = call(t, a, b, http.MethodGet, "/api/panic", nil)
	if err != nil || status != http.StatusInternalServerError {
		t.Errorf("a panicking route = %d %v, want 500", status, err)
	}
	status, body, err = call(t, a, b, http.MethodGet, "/api/big", nil)
	if err != nil || status != http.StatusInternalServerError || !strings.Contains(string(body), "answerTooLarge") {
		t.Errorf("an answer too large for the relay = %d %.80q %v, want a refusal", status, body, err)
	}
	status, _, err = call(t, a, b, http.MethodGet, "//elsewhere/api/whoami", nil)
	if err != nil || status != http.StatusBadRequest {
		t.Errorf("a path naming a host = %d %v, want 400", status, err)
	}
}

func TestAnAnswerFromAMemberNotApprovedHereDoesNotCount(t *testing.T) {
	url := relayServer(t)
	a := open(t, "alpha", setup{relay: url})
	b := open(t, "bravo", setup{relay: url})
	waitFor(t, "alpha to see bravo", func() bool { _, ok := memberOf(a.g, b.id); return ok })
	_, _, _ = call(t, a, b, http.MethodGet, "/api/whoami", nil)
	if err := b.g.Approve(a.id); err != nil {
		t.Fatal(err)
	}

	// bravo serves alpha now, but alpha never approved bravo.
	_, _, err := call(t, a, b, http.MethodGet, "/api/whoami", nil)
	var untrusted *relay.UntrustedAnswer
	if !errors.As(err, &untrusted) || untrusted.Status != http.StatusOK {
		t.Errorf("err = %v, want an UntrustedAnswer carrying bravo's 200", err)
	}
}

func TestAGroupOpensOnItsKeysAlone(t *testing.T) {
	url := relayServer(t)
	a := open(t, "alpha", setup{relay: url})
	b := open(t, "bravo", setup{relay: url, keysOnly: true})
	waitFor(t, "both on the relay", func() bool {
		_, okA := memberOf(a.g, b.id)
		_, okB := memberOf(b.g, a.id)
		return okA && okB
	})
	meet(t, a, b)
	if id := whoami(t, b, a); id != b.id {
		t.Errorf("alpha's app saw caller %q, want bravo", id)
	}
}

func TestAnInstanceThatTurnsThisOneAwayIsNotServed(t *testing.T) {
	url := relayServer(t)
	start := time.Now()
	a := open(t, "alpha", setup{relay: url, byPhrase: true})
	b := open(t, "bravo", setup{relay: url, byPhrase: true})
	waitFor(t, "alpha to see bravo", func() bool { _, ok := memberOf(a.g, b.id); return ok })
	waitFor(t, "bravo to see alpha", func() bool { _, ok := memberOf(b.g, a.id); return ok })
	meet(t, a, b)
	b.g.CloseToNew(start)
	if status, _, _ := call(t, a, b, http.MethodGet, "/api/whoami", nil); status != http.StatusForbidden {
		t.Fatalf("bravo turns alpha away with %d", status)
	}
	for range 3 {
		_, _, err := call(t, b, a, http.MethodGet, "/api/whoami", nil)
		var untrusted *relay.UntrustedAnswer
		if !errors.As(err, &untrusted) {
			t.Fatalf("bravo calls alpha: %v", err)
		}
		if untrusted.Status != http.StatusForbidden {
			t.Errorf("bravo, which alpha lists no more, is answered %d, want 403", untrusted.Status)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, ok := memberOf(a.g, b.id); ok {
		t.Error("alpha lists bravo, which turns it away")
	}
}

func TestAnInstanceThatAnswersAgainIsServedAndListed(t *testing.T) {
	url := relayServer(t)
	a := open(t, "alpha", setup{relay: url, byPhrase: true})
	b := open(t, "bravo", setup{relay: url, byPhrase: true, app: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/closed" {
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write(strangerRefusal.body)
	})})
	waitFor(t, "alpha to see bravo", func() bool { _, ok := memberOf(a.g, b.id); return ok })
	waitFor(t, "bravo to see alpha", func() bool { _, ok := memberOf(b.g, a.id); return ok })
	meet(t, a, b)
	if status, _, _ := call(t, a, b, http.MethodGet, "/closed", nil); status != http.StatusForbidden {
		t.Fatalf("bravo turns alpha away with %d", status)
	}
	waitFor(t, "alpha to serve bravo again", func() bool {
		status, _, _ := call(t, b, a, http.MethodGet, "/api/whoami", nil)
		return status == http.StatusOK
	})
	if _, ok := memberOf(a.g, b.id); !ok {
		t.Error("alpha serves bravo and does not list it")
	}
}
