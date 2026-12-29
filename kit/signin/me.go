package signin

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/junkerderprovinz/parleyport/kit/sealedkey"
	"github.com/junkerderprovinz/parleyport/kit/signin/internal/token"
)

func (a *Auth) getMe(w http.ResponseWriter, r *http.Request, f *found) {
	out := struct {
		Visitor
		Owner        bool `json:"owner"`
		Password     bool `json:"password"`
		TwoFactor    bool `json:"twoFactor"`
		RecoveryLeft int  `json:"recoveryLeft"`
		Fresh        bool `json:"fresh"`
		AskPassword  bool `json:"askPassword"`
		Pinned       bool `json:"pinned"`
	}{Visitor: f.v, Fresh: a.fresh(f), AskPassword: a.asks(r.Context(), f)}
	if f.v.Account != "" {
		acc, err := a.account(r.Context(), f.v.Account)
		if err != nil {
			a.internal(w, err)
			return
		}
		out.Owner, out.Password, out.TwoFactor, out.Pinned = acc.Owner, acc.hasPassword(), acc.twoFactor(), acc.pinned
		out.RecoveryLeft = len(acc.Recovery) + len(acc.LegacyRecovery)
		if a.appCodes(acc) {
			out.RecoveryLeft = a.cfg.Codes.CodesLeft()
		}
	}
	ok(w, out)
}

// checkNew answers when pw cannot be a password and reports whether it can.
func (a *Auth) checkNew(w http.ResponseWriter, pw string) bool {
	if err := a.newPassword(pw); err != nil {
		a.answer(w, nil, nil, err)
		return false
	}
	return true
}

// newPassword refuses only what cannot be a password. One under
// MinPassword is taken, with a hint in the answer.
func (a *Auth) newPassword(pw string) error {
	switch {
	case pw == "":
		return refuse(http.StatusBadRequest, "passwordMissing")
	case len(pw) > maxPassword:
		return refuse(http.StatusBadRequest, "passwordLong")
	}
	return nil
}

// hint adds short to out when pw is under MinPassword, for the app to say
// so.
func (a *Auth) hint(pw string, out map[string]any) map[string]any {
	if utf8.RuneCountInString(pw) < a.minPass {
		out["short"] = true
	}
	return out
}

func (a *Auth) putPassword(w http.ResponseWriter, r *http.Request, f *found) {
	var in struct {
		Name    string `json:"name"`
		Current string `json:"current"`
		Next    string `json:"next"`
	}
	if !readJSON(w, r, smallBody, &in) || !a.checkNew(w, in.Next) {
		return
	}
	if f.v.Via == ViaAnyone {
		a.firstPassword(w, r, f, strings.TrimSpace(in.Name), in.Next)
		return
	}
	if f.v.Account == "" || f.v.session == "" && f.v.Via != ViaNoSignIn {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	ctx := r.Context()
	acc, err := a.account(ctx, f.v.Account)
	if err != nil {
		a.internal(w, err)
		return
	}
	if !acc.hasPassword() {
		fail(w, http.StatusForbidden, "notLocal")
		return
	}
	if acc.pinned {
		fail(w, http.StatusConflict, "pinned")
		return
	}
	if a.guessedTooOften(w, acc) {
		return
	}
	good, err := a.checkPassword(ctx, acc, in.Current)
	if err != nil {
		a.answer(w, r, f, err)
		return
	}
	// With the sign-in off there is no reset, so a recovery code is the way
	// past a forgotten password here.
	byCode := !good && a.appCodes(acc) && sealedkey.NormalCode(in.Current) != ""
	if !good && !byCode {
		a.wrongPassword(w, r, acc)
		return
	}
	hash, err := a.hashPassword(in.Next)
	if err != nil {
		a.internal(w, err)
		return
	}
	a.mu.Lock()
	acc, err = a.stillValid(ctx, f)
	if err != nil {
		a.mu.Unlock()
		fail(w, http.StatusUnauthorized, "signInFirst")
		return
	}
	if byCode {
		if good, err = a.useAppCode(ctx, in.Current); !good {
			a.mu.Unlock()
			if err != nil {
				a.answer(w, r, f, err)
				return
			}
			a.wrongPassword(w, r, acc)
			return
		}
	}
	a.limits.clear(a.guessKey(acc))
	acc.Password, acc.LegacyPassword = hash, ""
	acc.Epoch++
	docs := append(a.endingsOf(acc, EndPassword), a.doc(kindAccount, acc.ID, acc))
	if f.v.session != "" {
		docs = append(docs, a.newSession(w, r, f, a.reissue(r, f, acc))...)
	}
	err = a.cfg.Store.Apply(ctx, docs...)
	a.mu.Unlock()
	if err != nil {
		a.internal(w, err)
		return
	}
	a.runEndings(ctx)
	a.heardPassword(ctx, acc, in.Next)
	a.note(ctx, r, Entry{Account: acc.ID, Name: acc.Name, Result: "passwordChanged"})
	ok(w, a.hint(in.Next, map[string]any{}))
}

// passwordAgain checks the password of the signed-in account a change asks
// for again, under the same throttle as a sign-in.
func (a *Auth) passwordAgain(w http.ResponseWriter, r *http.Request, acc *account, pw string) bool {
	if a.guessedTooOften(w, acc) {
		return false
	}
	good, err := a.checkPassword(r.Context(), acc, pw)
	if errors.Is(err, errBusy) {
		throttled(w, hashWait)
		return false
	}
	if err != nil {
		a.internal(w, err)
		return false
	}
	if !good {
		a.wrongPassword(w, r, acc)
		return false
	}
	a.limits.clear(a.guessKey(acc))
	return true
}

// guessKey is what the wrong passwords for acc count under, the same as at
// the sign-in.
func (a *Auth) guessKey(acc *account) string {
	if a.cfg.Owner && acc.Owner {
		return "name:owner"
	}
	return "name:" + strings.ToLower(acc.Name)
}

// guessedTooOften reports whether the next guess at acc's password has to
// wait, and answers so.
func (a *Auth) guessedTooOften(w http.ResponseWriter, acc *account) bool {
	wait := a.limits.wait(perName, a.guessKey(acc), a.now())
	if wait > 0 {
		throttled(w, wait)
	}
	return wait > 0
}

func (a *Auth) wrongPassword(w http.ResponseWriter, r *http.Request, acc *account) {
	a.limits.fail(perName, a.guessKey(acc), a.now())
	a.note(r.Context(), r, Entry{Account: acc.ID, Name: acc.Name, Via: ViaPassword, Result: "wrongPassword"})
	fail(w, http.StatusUnauthorized, "wrongPassword")
}

// firstPassword sets the password that closes an open app. Whoever sets it
// becomes the owner and is signed in.
func (a *Auth) firstPassword(w http.ResponseWriter, r *http.Request, f *found, name, pw string) {
	ctx := r.Context()
	if name == "" {
		name = a.roles[0]
	}
	hash, err := a.hashPassword(pw)
	if err != nil {
		a.internal(w, err)
		return
	}
	a.mu.Lock()
	if !a.Anyone() {
		a.mu.Unlock()
		fail(w, http.StatusConflict, "passwordSet")
		return
	}
	acc, err := a.owner(ctx)
	if errors.Is(err, ErrNotFound) {
		acc, err = a.newOwner(ctx, name)
	}
	if err != nil {
		a.mu.Unlock()
		a.answer(w, r, f, err)
		return
	}
	acc.Password, acc.LegacyPassword = hash, ""
	acc.Epoch++
	docs, err := a.openTokens(ctx)
	if err != nil {
		a.mu.Unlock()
		a.internal(w, err)
		return
	}
	// A first password closes the app, whatever the switch said under an
	// earlier one.
	s, err := a.settings(ctx)
	if err != nil {
		a.mu.Unlock()
		a.internal(w, err)
		return
	}
	s.NoSignIn = false
	docs = append(docs, a.doc(kindMeta, settingsID, s))
	docs = append(docs, a.endingsOf(acc, EndFirstPassword)...)
	docs = append(docs, a.doc(kindAccount, acc.ID, acc))
	docs = append(docs, a.newSession(w, r, f, sessionOf(acc, ViaPassword, ""))...)
	err = a.cfg.Store.Apply(ctx, docs...)
	if err == nil {
		a.noSignIn.Store(false)
		err = a.refreshOpen(ctx)
	}
	a.mu.Unlock()
	if err != nil {
		a.internal(w, err)
		return
	}
	a.runEndings(ctx)
	a.heardPassword(ctx, acc, pw)
	a.note(ctx, r, Entry{Account: acc.ID, Name: acc.Name, Via: ViaPassword, Result: "firstPassword"})
	ok(w, a.hint(pw, map[string]any{"visitor": a.visitorOf(acc, ViaPassword, "")}))
}

// newOwner is the account the first password makes, under a name nobody
// holds. The caller holds mu.
func (a *Auth) newOwner(ctx context.Context, name string) (*account, error) {
	free, err := a.nameFree(ctx, name, "")
	if err != nil {
		return nil, err
	}
	if !free {
		return nil, refuse(http.StatusConflict, "nameTaken")
	}
	acc := &account{Name: name, Role: a.roles[0], Owner: true, Via: ViaPassword, Created: a.now()}
	if acc.ID, err = a.newAccountID(ctx); err != nil {
		return nil, err
	}
	return acc, a.changing(ctx, changeOf(ChangeCreate, acc))
}

// openOwner is the owner while the app is open, made without a password
// when there is none yet, with the docs that write it. The caller holds mu.
func (a *Auth) openOwner(ctx context.Context) (*account, []Doc, error) {
	acc, err := a.owner(ctx)
	if err == nil {
		return acc, nil, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return nil, nil, err
	}
	if acc, err = a.newOwner(ctx, a.roles[0]); err != nil {
		return nil, nil, err
	}
	return acc, []Doc{a.doc(kindAccount, acc.ID, acc)}, nil
}

// deletePassword takes the owner's password away. With no password left
// the app is open again, so every other way in goes with it.
func (a *Auth) deletePassword(w http.ResponseWriter, r *http.Request, f *found) {
	var in struct {
		Current string `json:"current"`
	}
	if !readJSON(w, r, smallBody, &in) {
		return
	}
	ctx := r.Context()
	acc, err := a.account(ctx, f.v.Account)
	if err != nil {
		a.internal(w, err)
		return
	}
	if !acc.Owner || !acc.hasPassword() {
		fail(w, http.StatusForbidden, "notOwner")
		return
	}
	if acc.pinned {
		fail(w, http.StatusConflict, "pinned")
		return
	}
	if !a.passwordAgain(w, r, acc, in.Current) {
		return
	}
	a.mu.Lock()
	if err := a.othersSignIn(ctx, acc.ID); err != nil {
		a.mu.Unlock()
		a.answer(w, r, f, err)
		return
	}
	docs, err := a.openUp(ctx)
	if err == nil {
		err = a.cfg.Store.Apply(ctx, docs...)
	}
	if err == nil {
		err = a.refreshOpen(ctx)
	}
	a.mu.Unlock()
	if err != nil {
		a.internal(w, err)
		return
	}
	a.clearCookie(w, r, "session", "/")
	a.runEndings(ctx)
	a.note(ctx, r, Entry{Account: acc.ID, Name: acc.Name, Result: "passwordRemoved"})
	ok(w, nil)
}

// othersSignIn refuses, in an app with many accounts, to open while an
// account but the owner still signs in with a password or a sign-in
// service, since opening would take their ways in. The caller holds mu.
func (a *Auth) othersSignIn(ctx context.Context, owner string) error {
	if a.cfg.Owner {
		return nil
	}
	all, err := a.accounts(ctx)
	if err != nil {
		return err
	}
	bound, _, err := listOf[identity](ctx, a, kindIdentity)
	if err != nil {
		return err
	}
	for _, acc := range all {
		if acc.ID != owner && acc.hasPassword() {
			return refuse(http.StatusConflict, "othersSignIn")
		}
	}
	for _, idn := range bound {
		if idn.Account != owner {
			return refuse(http.StatusConflict, "othersSignIn")
		}
	}
	return nil
}

// openUp is every change that takes the app back to open: no password, no
// second factor, no passkeys, tokens or sessions, every sign-in service
// off. The caller holds mu.
func (a *Auth) openUp(ctx context.Context) ([]Doc, error) {
	all, err := a.accounts(ctx)
	if err != nil {
		return nil, err
	}
	if a.cfg.Codes != nil {
		if err := a.cfg.Codes.DropCodes(); err != nil {
			return nil, err
		}
	}
	var docs []Doc
	for _, acc := range all {
		acc.Password, acc.LegacyPassword = "", ""
		acc.TOTP, acc.TOTPPending, acc.Recovery, acc.LegacyRecovery = nil, nil, nil, nil
		acc.Epoch++
		docs = append(docs, a.endingsOf(acc, EndOpened)...)
		docs = append(docs, a.doc(kindAccount, acc.ID, acc))
	}
	for _, kind := range []string{kindSession, kindToken, kindPasskey} {
		more, err := a.wipe(ctx, kind, func([]byte) bool { return true })
		if err != nil {
			return nil, err
		}
		docs = append(docs, more...)
	}
	more, _, err := a.pauseOutside(ctx)
	if err != nil {
		return nil, err
	}
	return append(docs, more...), nil
}

// wipe returns deletes for every document of kind that match accepts.
func (a *Auth) wipe(ctx context.Context, kind string, match func([]byte) bool) ([]Doc, error) {
	list, err := a.cfg.Store.List(ctx, kind)
	if err != nil {
		return nil, err
	}
	var docs []Doc
	for _, d := range list {
		if match(d.Data) {
			docs = append(docs, gone(kind, d.ID))
		}
	}
	return docs, nil
}

func (a *Auth) postConfirm(w http.ResponseWriter, r *http.Request, f *found) {
	var in struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, smallBody, &in) {
		return
	}
	ctx := r.Context()
	if f.v.session == "" {
		fail(w, http.StatusForbidden, "forbidden")
		return
	}
	if s, err := a.settings(ctx); err != nil || s.NoQuestion {
		fail(w, http.StatusConflict, "confirmOff")
		return
	}
	acc, err := a.account(ctx, f.v.Account)
	if err != nil {
		a.internal(w, err)
		return
	}
	if !acc.hasPassword() {
		fail(w, http.StatusForbidden, "notLocal")
		return
	}
	if !a.passwordAgain(w, r, acc, in.Password) {
		return
	}
	a.heardPassword(ctx, acc, in.Password)
	a.mu.Lock()
	s := new(session)
	err = a.load(ctx, kindSession, f.v.session, s)
	if err == nil {
		s.SignedAt = a.now()
		err = a.cfg.Store.Apply(ctx, a.doc(kindSession, f.v.session, s))
	}
	a.mu.Unlock()
	if err != nil {
		a.internal(w, err)
		return
	}
	ok(w, nil)
}

func newID() string { return token.Random(12) }

func equal(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
