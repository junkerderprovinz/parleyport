package signin_test

import (
	"testing"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/signin"
	"github.com/junkerderprovinz/parleyport/kit/signin/signintest"
)

func TestTheAppAsksForThePasswordBeforeAStaleChange(t *testing.T) {
	a := newApp(t)
	owner := a.owner()
	if got := owner.api("GET", "settings", nil).json(t)["askPassword"]; got != true {
		t.Fatalf("askPassword is %v by default", got)
	}
	a.clock.Add(11 * time.Minute)
	r := owner.api("POST", "me/tokens", map[string]any{"name": "script", "scopes": []string{"read"}})
	want(t, r, 403, "signInAgain")
	if r.json(t)["askPassword"] != true {
		t.Fatalf("signInAgain does not offer the password: %s", r.Body)
	}
	if owner.api("GET", "me", nil).json(t)["askPassword"] != true {
		t.Fatal("me does not say the app asks")
	}
	want(t, owner.api("POST", "me/confirm", map[string]string{"password": ownerPassword}), 200, "")
	want(t, owner.api("POST", "me/tokens", map[string]any{"name": "script", "scopes": []string{"read"}}), 200, "")
}

func TestWithoutTheQuestionAStaleChangeWantsANewSignIn(t *testing.T) {
	a := newApp(t)
	owner := a.owner()
	want(t, owner.api("PATCH", "settings", map[string]bool{"askPassword": false}), 200, "")
	a.open()
	if got := owner.api("GET", "settings", nil).json(t)["askPassword"]; got != false {
		t.Fatalf("the setting did not last: %v", got)
	}
	a.clock.Add(11 * time.Minute)
	r := owner.api("POST", "me/tokens", map[string]any{"name": "script", "scopes": []string{"read"}})
	want(t, r, 403, "signInAgain")
	if r.json(t)["askPassword"] != false {
		t.Fatalf("signInAgain still offers the password: %s", r.Body)
	}
	want(t, owner.api("POST", "me/confirm", map[string]string{"password": ownerPassword}), 409, "confirmOff")
	fresh := a.signIn()
	want(t, fresh.api("POST", "me/tokens", map[string]any{"name": "script", "scopes": []string{"read"}}), 200, "")
}

func TestOnlyAnAdminSetsTheQuestion(t *testing.T) {
	a := newApp(t, manyAccounts)
	owner := a.owner()
	addAccount(t, owner, "anna", "viewer")
	want(t, a.signInAs("anna").api("PATCH", "settings", map[string]bool{"askPassword": false}), 403, "forbidden")
}

func TestAnAccountWithoutAPasswordIsNotAskedForOne(t *testing.T) {
	a := newApp(t)
	owner := a.owner()
	p, id := addService(t, a, owner, "pocket-id")
	p.Next(signintest.Person{Subject: "sub-anna", Name: "anna", Groups: []string{"family"}})
	anna := a.browser()
	anna.serviceSignIn(p, id)
	a.clock.Add(6 * time.Minute)
	r := anna.api("POST", "me/tokens", map[string]any{"name": "script", "scopes": []string{"read"}})
	want(t, r, 403, "signInAgain")
	if r.json(t)["askPassword"] != false {
		t.Fatalf("an account without a password is asked for one: %s", r.Body)
	}
}

func TestWithTheSignInOffEveryoneIsTheOwner(t *testing.T) {
	a := newApp(t, manyAccounts)
	owner := a.owner()
	addAccount(t, owner, "anna", "viewer")
	want(t, a.signInAs("anna").api("PATCH", "settings", map[string]bool{"signIn": false}), 403, "forbidden")
	a.clock.Add(11 * time.Minute)
	want(t, owner.api("PATCH", "settings", map[string]bool{"signIn": false}), 403, "signInAgain")
	want(t, owner.api("POST", "me/confirm", map[string]string{"password": ownerPassword}), 200, "")
	want(t, owner.api("PATCH", "settings", map[string]bool{"signIn": false}), 200, "")
	a.open()

	visitor := a.browser()
	if v := visitor.visitor(); v.Via != signin.ViaNoSignIn || v.Role != "admin" {
		t.Fatalf("a visitor is %+v", v)
	}
	if got := visitor.api("GET", "options", nil).json(t); got["open"] != false || got["signedIn"] != true {
		t.Fatalf("options = %v", got)
	}
	want(t, visitor.api("POST", "me/tokens", map[string]any{"name": "script", "scopes": []string{"read"}}), 401, "signInFirst")
	if visitor.api("GET", "me", nil).json(t)["askPassword"] != false {
		t.Error("a visitor without a session is asked for the password")
	}
	if v := a.signInAs("anna").visitor(); v.Name != "anna" || v.Role != "viewer" {
		t.Errorf("who signs in anyway is %+v", v)
	}
	bearer := a.browser()
	bearer.header.Set("Authorization", "Bearer al_wrong")
	if v := bearer.visitor(); v.Via != "" {
		t.Errorf("a wrong token is %+v", v)
	}

	want(t, visitor.api("PATCH", "settings", map[string]bool{"signIn": true}), 200, "")
	if v := a.browser().visitor(); v.Via != "" {
		t.Errorf("with the sign-in on again a visitor is %+v", v)
	}
}

func TestAFirstPasswordTurnsTheSignInOn(t *testing.T) {
	a := newApp(t)
	owner := a.owner()
	want(t, owner.api("PATCH", "settings", map[string]bool{"signIn": false}), 200, "")
	want(t, owner.api("DELETE", "me/password", map[string]string{"current": ownerPassword}), 200, "")
	a.owner()
	if v := a.browser().visitor(); v.Via != "" {
		t.Errorf("behind the new password a visitor is %+v", v)
	}
}

func TestWithTheSignInOffTheCurrentPasswordChangesIt(t *testing.T) {
	a := newApp(t)
	owner := a.owner()
	want(t, owner.api("PATCH", "settings", map[string]bool{"signIn": false}), 200, "")

	visitor := a.browser()
	want(t, visitor.api("PUT", "me/password", map[string]string{"next": "another good password"}), 401, "wrongPassword")
	want(t, visitor.api("PUT", "me/password", map[string]string{"current": "a guess", "next": "another good password"}), 401, "wrongPassword")
	want(t, visitor.api("PUT", "me/password", map[string]string{"current": ownerPassword, "next": "another good password"}), 200, "")
	if visitor.cookie("session") != nil {
		t.Error("the change signs the visitor in")
	}
	if v := visitor.visitor(); v.Via != signin.ViaNoSignIn {
		t.Errorf("after the change the visitor is %+v", v)
	}
	if v := owner.visitor(); v.Via != signin.ViaNoSignIn {
		t.Errorf("the owner's session outlives the change: %+v", v)
	}
	want(t, a.browser().api("POST", "login", map[string]string{"password": ownerPassword}), 401, "wrongPassword")
	want(t, a.browser().api("POST", "login", map[string]string{"password": "another good password"}), 200, "")
}

func TestWithTheSignInOffTheCurrentPasswordRemovesIt(t *testing.T) {
	a := newApp(t)
	want(t, a.owner().api("PATCH", "settings", map[string]bool{"signIn": false}), 200, "")
	visitor := a.browser()
	want(t, visitor.api("DELETE", "me/password", map[string]string{"current": "a guess"}), 401, "wrongPassword")
	want(t, visitor.api("DELETE", "me/password", map[string]string{"current": ownerPassword}), 200, "")
	if v := visitor.visitor(); v.Via != signin.ViaAnyone {
		t.Errorf("without a password a visitor is %+v", v)
	}
}

func TestWithTheSignInOffGuessesAtThePasswordAreSlowedDown(t *testing.T) {
	a := newApp(t)
	want(t, a.owner().api("PATCH", "settings", map[string]bool{"signIn": false}), 200, "")
	visitor := a.browser()
	for i := 0; ; i++ {
		method, body := "PUT", map[string]string{"current": "a guess", "next": "another good password"}
		if i%2 == 1 {
			method, body = "DELETE", map[string]string{"current": "a guess"}
		}
		if visitor.api(method, "me/password", body).Status == 429 {
			break
		}
		if i == 50 {
			t.Fatal("fifty wrong guesses in a row are all checked")
		}
	}
	want(t, visitor.api("PUT", "me/password", map[string]string{"current": ownerPassword, "next": "another good password"}), 429, "throttled")
	want(t, visitor.api("DELETE", "me/password", map[string]string{"current": ownerPassword}), 429, "throttled")
}

func TestWithTheSignInOffOnlyOneOfTwoChangesAtOnceCounts(t *testing.T) {
	a := newApp(t)
	want(t, a.owner().api("PATCH", "settings", map[string]bool{"signIn": false}), 200, "")
	status := make(chan int, 2)
	for _, next := range []string{"the first new password", "the second new password"} {
		b := a.browser()
		go func() {
			status <- b.api("PUT", "me/password", map[string]string{"current": ownerPassword, "next": next}).Status
		}()
	}
	if one, two := <-status, <-status; one+two != 200+401 {
		t.Errorf("two changes at once = %d and %d", one, two)
	}
}
