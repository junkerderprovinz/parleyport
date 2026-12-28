package signin_test

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/signin"
)

// phoneDoor lets in a request with the header a paired phone sends, as the
// account the app paired it with.
func phoneDoor(account *string) option {
	return func(c *signin.Config) {
		c.Hooks.Doors = []signin.Door{func(r *http.Request) (signin.Visitor, bool) {
			if r.Header.Get("X-Phone") != "paired" {
				return signin.Visitor{}, false
			}
			return signin.Visitor{Account: *account, Role: "admin", Scopes: []string{"read"}}, true
		}}
	}
}

func TestADoorLetsInWithTheRoleThePackageKeeps(t *testing.T) {
	var account string
	a := newApp(t, manyAccounts, phoneDoor(&account))
	owner := a.owner()
	account = addAccount(t, owner, "anna", "viewer")
	phone := a.browser()
	phone.header.Set("X-Phone", "paired")
	v := phone.visitor()
	if v.Via != signin.ViaDoor || v.Name != "anna" || v.Role != "viewer" || len(v.Scopes) != 1 {
		t.Fatalf("the phone is %+v", v)
	}
	want(t, phone.api("POST", "me/tokens", map[string]any{"name": "x", "scopes": []string{"read"}}), 403, "forbidden")

	owner.api("PATCH", "accounts/"+account, map[string]any{"blocked": true})
	if v := phone.visitor(); v.Via != "" {
		t.Fatalf("a door let a blocked account in: %+v", v)
	}
	account = "nobody"
	if v := phone.visitor(); v.Via != "" {
		t.Fatalf("a door let an unknown account in: %+v", v)
	}
}

func TestHooksHearSignInsAndTheLog(t *testing.T) {
	var mu sync.Mutex
	var signedIn []signin.Visitor
	var results []string
	a := newApp(t, func(c *signin.Config) {
		c.Hooks.SignedIn = func(_ context.Context, v signin.Visitor, _ []string) {
			mu.Lock()
			signedIn = append(signedIn, v)
			mu.Unlock()
		}
		c.Hooks.Logged = func(_ context.Context, e signin.Entry) {
			mu.Lock()
			results = append(results, e.Result)
			mu.Unlock()
		}
	})
	a.owner()
	a.browser().api("POST", "login", map[string]string{"password": "wrong password"})
	a.signIn()
	mu.Lock()
	defer mu.Unlock()
	if len(signedIn) != 1 || signedIn[0].Via != signin.ViaPassword {
		t.Fatalf("SignedIn heard %+v", signedIn)
	}
	if len(results) != 3 || results[0] != "firstPassword" || results[1] != "wrongPassword" || results[2] != "ok" {
		t.Fatalf("Logged heard %v", results)
	}
}

func TestEndingsWaitUntilTheAppTakesThem(t *testing.T) {
	a := newApp(t)
	failing := true
	var got []string
	a.cfg.Hooks.Ended = func(_ context.Context, account string, what signin.Ending) error {
		if failing {
			return context.DeadlineExceeded
		}
		got = append(got, string(what))
		return nil
	}
	a.open()
	a.owner()
	if len(got) != 0 {
		t.Fatal("a failing hook took the ending")
	}
	failing = false
	a.open()
	if len(got) != 1 || got[0] != "firstPassword" {
		t.Fatalf("after a restart the hook got %v", got)
	}
}

func TestTheAppHearsEveryPasswordThatCounts(t *testing.T) {
	var mu sync.Mutex
	var heard []string
	log := &logBuffer{}
	a := newApp(t, manyAccounts, withLog(log), func(c *signin.Config) {
		c.Hooks.Password = func(_ context.Context, account, password string) {
			mu.Lock()
			heard = append(heard, account+" "+password)
			mu.Unlock()
		}
	})
	owner := a.owner()
	me := owner.visitor().Account
	anna := addAccount(t, owner, "anna", "viewer")
	a.browser().api("POST", "login", map[string]string{"name": "anna", "password": "wrong"})
	a.signInAs("anna")
	want(t, owner.api("PUT", "me/password", map[string]string{"current": ownerPassword, "next": "second"}), 200, "")
	code := resetCode(t, a, log)
	want(t, a.browser().api("POST", "reset", map[string]string{"code": code, "password": "third"}), 200, "")

	mu.Lock()
	defer mu.Unlock()
	if want := []string{me + " " + ownerPassword, anna + " password of anna", anna + " password of anna", me + " second", me + " third"}; !slices.Equal(heard, want) {
		t.Errorf("heard %q, want %q", heard, want)
	}
}

// lastHeard keeps the password the app took last, once taking it is done.
type lastHeard struct {
	mu       sync.Mutex
	password string
}

func (l *lastHeard) set(password string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.password = password
}

func (l *lastHeard) get() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.password
}

func TestASignInStillBeingHeardGivesWayToAPasswordChange(t *testing.T) {
	var last lastHeard
	var hold atomic.Bool
	hearing, release := make(chan struct{}), make(chan struct{})
	a := newApp(t, func(c *signin.Config) {
		c.Hooks.Password = func(_ context.Context, _, password string) {
			if hold.CompareAndSwap(true, false) {
				close(hearing)
				<-release
			}
			last.set(password)
		}
	})
	owner, other := a.owner(), a.browser()
	hold.Store(true)
	var wg sync.WaitGroup
	wg.Go(func() { other.api("POST", "login", map[string]string{"password": ownerPassword}) })
	<-hearing
	changed := make(chan struct{})
	wg.Go(func() {
		defer close(changed)
		owner.api("PUT", "me/password", map[string]string{"current": ownerPassword, "next": "second"})
	})
	select {
	case <-changed:
	case <-time.After(2 * time.Second):
	}
	close(release)
	wg.Wait()
	if got := last.get(); got != "second" {
		t.Errorf("the app holds %q, want the password in force", got)
	}
}

func TestASignInCheckedBeforeAPasswordChangeIsNotHeardAfterIt(t *testing.T) {
	var last lastHeard
	var hold atomic.Bool
	checked, release := make(chan struct{}), make(chan struct{})
	old := &oldApp{}
	a := newApp(t, old.option(oldOwner()), func(c *signin.Config) {
		c.Hooks.Password = func(_ context.Context, _, password string) { last.set(password) }
		c.Legacy.Password = func(_ context.Context, hash, password string) (bool, error) {
			if hold.CompareAndSwap(true, false) {
				close(checked)
				<-release
			}
			return hash == "old:"+password, nil
		}
	})
	early, late := a.browser(), a.browser()
	hold.Store(true)
	var wg sync.WaitGroup
	wg.Go(func() { early.api("POST", "login", map[string]string{"password": ownerPassword}) })
	<-checked
	want(t, late.api("POST", "login", map[string]string{"password": ownerPassword}), 200, "")
	want(t, late.api("PUT", "me/password", map[string]string{"current": ownerPassword, "next": "second"}), 200, "")
	close(release)
	wg.Wait()
	if got := last.get(); got != "second" {
		t.Errorf("the app holds %q, want the password in force", got)
	}
}
