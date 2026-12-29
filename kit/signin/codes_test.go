package signin_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/junkerderprovinz/parleyport/kit/sealedkey"
	"github.com/junkerderprovinz/parleyport/kit/signin"
	"github.com/junkerderprovinz/parleyport/kit/signin/internal/totp"
)

const newPassword = "a brand new password"

func openBox(t *testing.T, path, machine string) *sealedkey.Box {
	t.Helper()
	box, err := sealedkey.Open(sealedkey.Options{Path: path, Machine: func() []string { return []string{machine} }})
	if err != nil {
		t.Fatal(err)
	}
	return box
}

// withBox has the app seal its key with the passwords and share the key's
// recovery codes.
func withBox(t *testing.T, path string) (*sealedkey.Box, option) {
	box := openBox(t, path, "server-one")
	return box, func(c *signin.Config) {
		c.Codes = box
		c.Hooks.Password = func(_ context.Context, account, password string) {
			if err := box.SetPassword(account, password); err != nil {
				t.Error(err)
			}
		}
	}
}

func newSharedCodes(t *testing.T, a *app) []string {
	t.Helper()
	codes, err := a.auth.NewCodes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return codes
}

// second signs a new browser in with the owner's password and code.
func (a *app) second(code string) reply {
	a.t.Helper()
	b := a.browser()
	b.api("POST", "login", map[string]string{"password": ownerPassword})
	return b.api("POST", "login/totp", map[string]string{"code": code})
}

func (a *app) resetWith(code string) reply {
	a.t.Helper()
	return a.browser().api("POST", "reset", map[string]string{"code": code, "password": newPassword})
}

func TestACodeOfTheKeySignsInOrOpensTheKeyOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	box, shared := withBox(t, path)
	a := newApp(t, shared)
	b := a.owner()
	_, codes := twoFactor(t, a, b)
	if len(codes) != 5 {
		t.Fatalf("%d codes", len(codes))
	}
	want(t, a.second(strings.ToUpper(codes[0])), 200, "")
	want(t, a.second(codes[0]), 401, "wrongCode")
	if left := b.api("GET", "me", nil).json(t)["recoveryLeft"]; left != float64(4) || box.CodesLeft() != 4 {
		t.Errorf("recoveryLeft %v, %d in the box", left, box.CodesLeft())
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	copied := filepath.Join(t.TempDir(), "key.json")
	if err := os.WriteFile(copied, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	moved := openBox(t, copied, "server-two")
	if err := moved.Unlock(codes[0]); !errors.Is(err, sealedkey.ErrWrong) {
		t.Errorf("the used code opens the key: %v", err)
	}
	if err := moved.Unlock(codes[1]); err != nil {
		t.Errorf("an unused code does not open the key: %v", err)
	}
}

func TestTurningTwoFactorOnKeepsTheCodesThereAre(t *testing.T) {
	_, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared)
	b := a.owner()
	codes := newSharedCodes(t, a)
	if left := b.api("GET", "me", nil).json(t)["recoveryLeft"]; left != float64(5) {
		t.Errorf("recoveryLeft %v without two-factor", left)
	}
	if _, fresh := twoFactor(t, a, b); len(fresh) != 0 {
		t.Fatalf("new codes %q", fresh)
	}
	want(t, a.second(codes[2]), 200, "")
}

func TestACodeOfTheKeyTurnsTwoFactorOff(t *testing.T) {
	box, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared)
	b := a.owner()
	_, codes := twoFactor(t, a, b)
	want(t, b.api("DELETE", "me/totp", map[string]string{"code": codes[0]}), 200, "")
	if box.CodesLeft() != 4 {
		t.Errorf("%d codes left, want 4", box.CodesLeft())
	}
	if r := a.browser().api("POST", "login", map[string]string{"password": ownerPassword}); r.json(t)["step"] != nil {
		t.Error("still asks for a code")
	}
}

func TestACodeOfTheKeyResetsThePasswordOnce(t *testing.T) {
	box, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared)
	_, codes := twoFactor(t, a, a.owner())
	want(t, a.resetWith(codes[0]), 200, "")
	want(t, a.resetWith(codes[0]), 401, "resetRefused")
	want(t, a.browser().api("POST", "login", map[string]string{"password": newPassword}), 200, "")
	if box.CodesLeft() != 4 {
		t.Errorf("%d codes left, want the other 4", box.CodesLeft())
	}
	want(t, a.resetWith(codes[1]), 200, "")
}

func TestWrongCodesOfTheKeyMakeTheirAddressWait(t *testing.T) {
	_, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared)
	a.owner()
	codes := newSharedCodes(t, a)
	for range 5 {
		want(t, a.resetWith("aaaaa-aaaaa-aaaaa-aaaaa"), 401, "resetRefused")
	}
	want(t, a.resetWith(codes[0]), 429, "throttled")
}

func TestAResetThroughTheLogEndsTheCodesOfTheKey(t *testing.T) {
	log := &logBuffer{}
	box, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared, withLog(log))
	a.owner()
	codes := newSharedCodes(t, a)
	want(t, a.resetWith(resetCode(t, a, log)), 200, "")
	if box.CodesLeft() != 0 {
		t.Errorf("%d codes left", box.CodesLeft())
	}
	want(t, a.resetWith(codes[0]), 401, "resetRefused")
}

func TestRemovingThePasswordEndsTheCodesOfTheKey(t *testing.T) {
	box, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared)
	b := a.owner()
	newSharedCodes(t, a)
	want(t, b.api("DELETE", "me/password", map[string]string{"current": ownerPassword}), 200, "")
	if box.CodesLeft() != 0 {
		t.Errorf("%d codes left", box.CodesLeft())
	}
}

func TestACodeOfTheKeySetsNoPasswordWhileTheAppIsOpen(t *testing.T) {
	box, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared)
	want(t, a.owner().api("DELETE", "me/password", map[string]string{"current": ownerPassword}), 200, "")
	if err := box.SetPassword("elsewhere", ownerPassword); err != nil {
		t.Fatal(err)
	}
	codes := newSharedCodes(t, a)
	want(t, a.resetWith(codes[0]), 401, "resetRefused")
	if box.CodesLeft() != 5 {
		t.Errorf("%d codes left, want 5", box.CodesLeft())
	}
}

func TestACodeOfTheKeyLeavesAPinnedPasswordAlone(t *testing.T) {
	hash, err := signin.HashPinned(ownerPassword)
	if err != nil {
		t.Fatal(err)
	}
	box, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared, func(c *signin.Config) { c.PinnedPassword.Hash = hash })
	a.signIn()
	codes := newSharedCodes(t, a)
	want(t, a.resetWith(codes[0]), 409, "pinned")
	if box.CodesLeft() != 5 {
		t.Errorf("%d codes left, want 5", box.CodesLeft())
	}
}

func TestTheCodesOfAnAccountCountUntilThereAreNewOnes(t *testing.T) {
	a := newApp(t)
	_, old := twoFactor(t, a, a.owner())
	_, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a.cfg = withOption(a.cfg, shared)
	a.open()
	want(t, a.second(old[0]), 200, "")
	codes := newSharedCodes(t, a)
	want(t, a.second(old[1]), 401, "wrongCode")
	want(t, a.second(codes[0]), 200, "")
}

func TestTheAccountMakesNewCodesOfTheKey(t *testing.T) {
	_, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared)
	b := a.owner()
	old := newSharedCodes(t, a)
	r := b.api("POST", "me/totp/codes", map[string]any{})
	want(t, r, 200, "")
	codes := r.json(t)["codes"].([]any)
	if len(codes) != 5 {
		t.Fatalf("%d new codes", len(codes))
	}
	want(t, a.resetWith(old[0]), 401, "resetRefused")
	want(t, a.resetWith(codes[0].(string)), 200, "")
}

func TestTheCodesOfTheKeyBelongToTheOwner(t *testing.T) {
	box, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared, func(c *signin.Config) { c.Owner = false })
	admin := a.browser()
	want(t, admin.api("PUT", "me/password", map[string]string{"name": "anna", "next": ownerPassword}), 200, "")
	want(t, admin.api("POST", "accounts", map[string]string{"name": "ben", "password": ownerPassword, "role": "admin"}), 200, "")
	codes := newSharedCodes(t, a)

	ben := a.browser()
	want(t, ben.api("POST", "login", map[string]string{"name": "ben", "password": ownerPassword}), 200, "")
	secret, own := twoFactor(t, a, ben)
	if len(own) != 10 {
		t.Errorf("another account got %d codes, want 10 of its own", len(own))
	}
	next := a.browser()
	next.api("POST", "login", map[string]string{"name": "ben", "password": ownerPassword})
	want(t, next.api("POST", "login/totp", map[string]string{"code": codes[0]}), 401, "wrongCode")
	want(t, next.api("POST", "login/totp", map[string]string{"code": totp.Code(secret, a.clock.Now())}), 200, "")

	reset := map[string]string{"code": codes[0], "password": newPassword, "name": "ben"}
	want(t, a.browser().api("POST", "reset", reset), 401, "resetRefused")
	if box.CodesLeft() != 5 {
		t.Errorf("%d codes left, want 5", box.CodesLeft())
	}
	reset["name"] = "Anna"
	want(t, a.browser().api("POST", "reset", reset), 200, "")
}

func TestCodesWaitForAPasswordTheKeyKnows(t *testing.T) {
	_, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	deaf := true
	a := newApp(t, shared, func(c *signin.Config) {
		hears := c.Hooks.Password
		c.Hooks.Password = func(ctx context.Context, account, password string) {
			if !deaf {
				hears(ctx, account, password)
			}
		}
	})
	b := a.owner()
	want(t, b.api("POST", "me/totp/codes", map[string]any{}), 403, "signInAgain")
	if _, err := a.auth.NewCodes(t.Context()); !errors.Is(err, sealedkey.ErrNoPassword) {
		t.Errorf("NewCodes = %v", err)
	}
	deaf = false
	want(t, b.api("POST", "me/confirm", map[string]string{"password": ownerPassword}), 200, "")
	want(t, b.api("POST", "me/totp/codes", map[string]any{}), 200, "")
}

func TestNewCodesNeedTheAppsOwn(t *testing.T) {
	if _, err := newApp(t).auth.NewCodes(t.Context()); err == nil {
		t.Error("an app without codes of its own made some")
	}
}

func TestACodeOfTheKeyStandsInForTheForgottenPassword(t *testing.T) {
	box, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared)
	owner := a.owner()
	codes := newSharedCodes(t, a)
	want(t, owner.api("PATCH", "settings", map[string]bool{"signIn": false}), 200, "")

	change := func(current, next string) reply {
		return a.browser().api("PUT", "me/password", map[string]string{"current": current, "next": next})
	}
	want(t, change(codes[0], newPassword), 200, "")
	want(t, change(codes[0], "one more good password"), 401, "wrongPassword")
	if box.CodesLeft() != 4 {
		t.Errorf("%d codes left, want the other 4", box.CodesLeft())
	}
	want(t, change(newPassword, "one more good password"), 200, "")
}

func TestARefusedPasswordChangeKeepsTheCode(t *testing.T) {
	box, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared)
	b := a.owner()
	codes := newSharedCodes(t, a)
	want(t, b.api("PUT", "me/password", map[string]string{"current": codes[0], "next": ""}), 400, "passwordMissing")

	hash, err := signin.HashPinned(ownerPassword)
	if err != nil {
		t.Fatal(err)
	}
	a.cfg.PinnedPassword.Hash = hash
	a.open()
	want(t, a.signIn().api("PUT", "me/password", map[string]string{"current": codes[0], "next": newPassword}), 409, "pinned")
	if box.CodesLeft() != 5 {
		t.Errorf("%d codes left, want 5", box.CodesLeft())
	}
}

func TestWrongCodesForThePasswordMakeTheOwnerWait(t *testing.T) {
	_, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared)
	b := a.owner()
	codes := newSharedCodes(t, a)
	change := func(code string) reply {
		return b.api("PUT", "me/password", map[string]string{"current": code, "next": newPassword})
	}
	for range 5 {
		want(t, change("aaaaa-aaaaa-aaaaa-aaaaa"), 401, "wrongPassword")
	}
	want(t, change(codes[0]), 429, "throttled")
}

func TestAPasswordThatLooksLikeACodeChangesItself(t *testing.T) {
	const lookalike = "abcde-fghjk-mnpqr-stuvw"
	box, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared)
	b := a.owner()
	newSharedCodes(t, a)
	want(t, b.api("PUT", "me/password", map[string]string{"current": ownerPassword, "next": lookalike}), 200, "")
	want(t, b.api("PUT", "me/password", map[string]string{"current": lookalike, "next": newPassword}), 200, "")
	if box.CodesLeft() != 5 {
		t.Errorf("%d codes left, want 5", box.CodesLeft())
	}
}

func TestOnlyThePasswordConfirmsOrRemovesIt(t *testing.T) {
	box, shared := withBox(t, filepath.Join(t.TempDir(), "key.json"))
	a := newApp(t, shared)
	b := a.owner()
	codes := newSharedCodes(t, a)
	want(t, b.api("POST", "me/confirm", map[string]string{"password": codes[0]}), 401, "wrongPassword")
	want(t, b.api("DELETE", "me/password", map[string]string{"current": codes[0]}), 401, "wrongPassword")
	if box.CodesLeft() != 5 {
		t.Errorf("%d codes left, want 5", box.CodesLeft())
	}
}
