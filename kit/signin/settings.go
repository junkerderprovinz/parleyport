package signin

import (
	"context"
	"errors"
	"net/http"
)

const settingsID = "settings"

// settings are the app-wide choices an admin makes about sign-in. Each field
// reads false for a store that never saved them, so the defaults are the
// zero values.
type settings struct {
	// NoQuestion turns off the password question before a change that wants
	// a fresh sign-in. Without the question, the visitor signs in anew.
	NoQuestion bool `json:"noQuestion,omitempty"`
	// NoSignIn lets everyone in as the owner without a sign-in.
	NoSignIn bool `json:"noSignIn,omitempty"`
}

func (a *Auth) settings(ctx context.Context) (settings, error) {
	var s settings
	if err := a.load(ctx, kindMeta, settingsID, &s); err != nil && !errors.Is(err, ErrNotFound) {
		return settings{}, err
	}
	return s, nil
}

// asks reports whether the app may ask f's visitor for the password to make
// a stale sign-in fresh again, which only an account with a password can
// answer.
func (a *Auth) asks(ctx context.Context, f *found) bool {
	s, err := a.settings(ctx)
	if err != nil || s.NoQuestion || f.v.Account == "" || f.v.Via == ViaNoSignIn {
		return false
	}
	acc, err := a.account(ctx, f.v.Account)
	return err == nil && acc.hasPassword()
}

// notFresh answers a change that wants a sign-in from moments ago, and says
// whether the app may ask for the password instead of a new sign-in.
func (a *Auth) notFresh(w http.ResponseWriter, r *http.Request, f *found) {
	fail(w, http.StatusForbidden, "signInAgain", "askPassword", a.asks(r.Context(), f))
}

// SignInAgain answers r as the contract answers a change that wants a
// fresh sign-in, for an app whose own change got ErrNotFresh from Mint.
func (a *Auth) SignInAgain(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	a.notFresh(w, r, a.foundIn(r))
}

func (a *Auth) getSettings(w http.ResponseWriter, r *http.Request, _ *found) {
	s, err := a.settings(r.Context())
	if err != nil {
		a.internal(w, err)
		return
	}
	ok(w, s.answer())
}

func (s settings) answer() map[string]bool {
	return map[string]bool{"askPassword": !s.NoQuestion, "signIn": !s.NoSignIn}
}

func (a *Auth) patchSettings(w http.ResponseWriter, r *http.Request, f *found) {
	var in struct {
		AskPassword *bool `json:"askPassword"`
		SignIn      *bool `json:"signIn"`
	}
	if !readJSON(w, r, smallBody, &in) {
		return
	}
	if in.SignIn != nil && !*in.SignIn && !a.fresh(f) {
		a.notFresh(w, r, f)
		return
	}
	ctx := r.Context()
	a.mu.Lock()
	if err := a.stillAllowed(ctx, f); err != nil {
		a.mu.Unlock()
		fail(w, http.StatusUnauthorized, "signInFirst")
		return
	}
	s, err := a.settings(ctx)
	if err == nil {
		if in.AskPassword != nil {
			s.NoQuestion = !*in.AskPassword
		}
		if in.SignIn != nil {
			s.NoSignIn = !*in.SignIn
		}
		err = a.cfg.Store.Apply(ctx, a.doc(kindMeta, settingsID, s))
	}
	if err == nil {
		a.noSignIn.Store(s.NoSignIn)
	}
	a.mu.Unlock()
	if err != nil {
		a.internal(w, err)
		return
	}
	ok(w, s.answer())
}
