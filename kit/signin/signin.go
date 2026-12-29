package signin

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/keys"
	"github.com/junkerderprovinz/parleyport/kit/signin/internal/password"
	"github.com/junkerderprovinz/parleyport/kit/signin/internal/token"
)

// Via is the way a visitor came in.
type Via string

const (
	ViaAnyone   Via = "open"     // nobody can sign in, so everyone is admin
	ViaNoSignIn Via = "noSignIn" // an admin turned the sign-in off, so everyone is the owner
	ViaPassword Via = "password"
	ViaPasskey  Via = "passkey"
	ViaService  Via = "service" // a sign-in service over OIDC
	ViaToken    Via = "token"
	ViaDoor     Via = "door" // a way in the app keeps for itself
)

// Ending is why the package ended an account's ways in, for Hooks.Ended.
type Ending string

const (
	EndFirstPassword Ending = "firstPassword" // the app closed, so what was set up while it was open ends
	EndPassword      Ending = "password"      // the password changed
	EndEverywhere    Ending = "everywhere"    // signed out everywhere
	EndReset         Ending = "reset"
	EndResetOther    Ending = "resetOther" // another account's reset ended every session and token
	EndBlocked       Ending = "blocked"
	EndRemoved       Ending = "removed"
	EndOpened        Ending = "opened"    // the last password was removed
	EndRole          Ending = "role"      // a lower role from the sign-in service or an admin
	EndTwoFactor     Ending = "twoFactor" // two-factor was turned on or off
	EndRevoked       Ending = "revoked"   // an admin ended every session, token and passkey
	EndRefused       Ending = "refused"   // Hooks.Admit turned the account away
	// EndWay is one way in that went on its own: a token, a passkey or the
	// binding to a sign-in service. Only Legacy.Drop hears it.
	EndWay Ending = "way"
)

// ErrNotFresh is what Mint returns when the visitor has to sign in again
// before making a new lasting way in.
var ErrNotFresh = errors.New("signin: sign in again first")

// Config is what an app gives Open.
type Config struct {
	// Domain prefixes every label the package MACs and seals under, and
	// names the cookies. Lower-case letters and digits, as the app's
	// keys.Domain.
	Domain keys.Domain
	// Name is what authenticator apps and passkey prompts show, such as the
	// app's name. Empty is the domain.
	Name string
	// Store keeps the documents, Seal is the app's own key.
	Store Store
	Seal  Sealer
	// Roles are the app's roles, most rights first. Roles[0] is the admin.
	// Empty is just "admin".
	Roles []string
	// ServiceRole is the role a newcomer gets from a sign-in service that
	// names none, one of Roles. Empty is Roles[0].
	ServiceRole string
	// Owner is for apps with one local account. Its sign-in asks for no
	// name, and every other account comes from a sign-in service.
	Owner bool
	// Scopes are what an API token can be narrowed to. Empty is "read" and
	// "all".
	Scopes []string
	// TokenPrefix starts every API token, two to eight lower-case letters,
	// so secret scanners can find them.
	TokenPrefix string
	// Public is where people reach the app, by scheme and host. Passkeys
	// and sign-in services need it, and it never comes from the request's
	// Host. Its path is where browsers find the package while Base is
	// empty, for an app behind a proxy that takes that path off.
	Public func() *url.URL
	// Base is the path the app serves the package under, such as /files/
	// behind a proxy that shares one host between apps. Empty is the path
	// of Public, or else /.
	Base string
	// Proxies are the proxies whose X-Forwarded-For and X-Forwarded-Proto
	// count for the client address and for https. No header from a proxy
	// ever signs anyone in.
	Proxies []netip.Prefix
	// TrustedPeer, when set, decides in place of Proxies whether the peer
	// of a request is such a proxy, for a peer without an address such as
	// one on a Unix socket. Proxies still name those further along
	// X-Forwarded-For.
	TrustedPeer func(*http.Request) bool
	// MinPassword is the length in characters under which a new password
	// comes with a hint. It never refuses one. Zero is 12.
	MinPassword int
	// NewID makes the id of a new account, for an app whose own tables
	// want ids of their form. Nil is 12 random characters. An id that an
	// account or a removed account the app has not cleaned up yet still
	// holds is never used.
	NewID func() (string, error)
	// Services are sign-in services the app sets up itself, such as from its
	// configuration file.
	Services []ServiceSpec
	// PinnedPassword is the owner's password when the app's operator sets it
	// from outside, such as from an environment variable. Only an app with
	// Owner takes one.
	PinnedPassword PinnedPassword
	// Codes are the owner's recovery codes in an app that keeps them itself,
	// such as in the *sealedkey.Box of its key. Each works once in place of
	// the authenticator app, of the reset code from the log or of the
	// current password when it is changed. Codes the owner already has from
	// the package count until there are new ones. Every other account, and
	// the owner while Codes is nil, gets codes from the package that stand
	// in for the authenticator app alone.
	Codes RecoveryCodes
	// Closed, while it reports true, keeps the app closed when no account
	// has a password, for an app that one of Services guards. Only those
	// services then let anyone in.
	Closed func() bool
	// Import returns the accounts the app had before it used the package.
	// It runs once, on a store without the package's documents, and what
	// it returns is written in one batch, so a failed import leaves nothing
	// behind and runs again on the next start.
	Import func(ctx context.Context) ([]Imported, error)
	Legacy Legacy
	Hooks  Hooks
	// Logger gets what goes wrong inside, and the reset code. Nil is
	// slog.Default.
	Logger *slog.Logger
	// Now is the clock, for tests. Nil is time.Now.
	Now func() time.Time
}

// RecoveryCodes are the recovery codes an app keeps, with the errors of
// sealedkey. The methods run under the lock of every sign-in, so they do not
// call the package.
type RecoveryCodes interface {
	// UseCode uses up a code. One that does not count is sealedkey.ErrWrong.
	UseCode(code string) error
	// NewCodes returns fresh codes in place of the ones so far.
	NewCodes() ([]string, error)
	// DropCodes ends every code.
	DropCodes() error
	// CodesLeft is how many codes are unused.
	CodesLeft() int
}

// PinnedPassword is a password set outside the app. While Hash is set it is
// the owner's only password: the one set in the app rests, and changing,
// removing or resetting it answers pinned. A new Hash ends the owner's
// sessions on the next Open.
type PinnedPassword struct {
	// Hash is the password as HashPinned writes it, or in the app's own
	// form when Check is set.
	Hash string
	// Check reports whether secret is the password hash stands for. Nil
	// reads a hash from HashPinned.
	Check func(hash, secret string) bool
}

// HashPinned hashes secret for PinnedPassword.Hash without a Check of the
// app's own, for a command that prints the value an operator sets.
func HashPinned(secret string) (string, error) {
	if secret == "" || len(secret) > maxPassword {
		return "", errors.New("signin: a pinned password needs 1 to 1024 bytes")
	}
	return password.Hash([]byte(secret))
}

// Hooks are where the app takes part in sign-in.
type Hooks struct {
	// Ended runs after the package ended ways in for account, so the app
	// ends its own: paired phones, keys of its own, shares. It runs again,
	// also after a restart, until it returns nil.
	Ended func(ctx context.Context, account string, what Ending) error
	// SignedIn runs after every sign-in with the service groups the sign-in
	// service reported.
	SignedIn func(ctx context.Context, v Visitor, groups []string)
	// Password runs with every password that somebody sets for account, signs
	// in with or confirms a change with, once it counts, for an app that
	// locks its key with it as well. It runs for one password at a time, and
	// not for one that was replaced meanwhile. The package keeps no password
	// itself.
	Password func(ctx context.Context, account, password string)
	// Admit runs whenever a sign-in service lets someone through, also on a
	// silent renewal, so the app decides who comes in. An error turns them
	// away and ends the sessions and tokens of their account. A role, unless
	// empty, is the account's role from then on, and a lower one ends its
	// sessions and tokens. The owner keeps its role, and turning it away ends
	// only this sign-in. Admit runs under the same lock as Changing.
	Admit func(ctx context.Context, in Arrival) (role string, err error)
	// Changing runs before the package writes a change to an account, so an
	// app with an account table of its own keeps it in step. An error stops
	// the change. It runs under the lock of every sign-in, so it does not
	// call the package and does not wait for what does.
	Changing func(ctx context.Context, c Change) error
	// Doors are the ways in the app keeps for itself, such as a paired
	// phone, asked in order after the package found nobody.
	Doors []Door
	// Logged gets every entry of the sign-in log, for notifications.
	Logged func(ctx context.Context, e Entry)
}

// Arrival is someone a sign-in service let through, for Hooks.Admit.
// Account is the account they come in as and Role its role now, both
// empty for a newcomer.
type Arrival struct {
	Service, Issuer, Subject, Name string
	Groups                         []string
	Account, Role                  string
}

// Door is a way in the app keeps for itself. It returns the account a
// request comes from, and Service and Scopes as the app sees them.
type Door func(r *http.Request) (Visitor, bool)

// Visitor is who a request comes from.
type Visitor struct {
	Account string   `json:"account,omitempty"`
	Name    string   `json:"name,omitempty"`
	Role    string   `json:"role"`
	Via     Via      `json:"via"`
	Service string   `json:"service,omitempty"` // the sign-in service, for ViaService
	Scopes  []string `json:"scopes,omitempty"`  // ViaToken only

	roles    []string
	session  string
	signedAt time.Time
	epoch    int
}

// AtLeast reports whether v's role has at least the rights of role.
func (v Visitor) AtLeast(role string) bool {
	have, need := slices.Index(v.roles, v.Role), slices.Index(v.roles, role)
	return have >= 0 && need >= 0 && have <= need
}

// Auth is the sign-in of one app.
type Auth struct {
	cfg         Config
	d           string
	fixedBase   string
	serviceRole string
	roles       []string
	scopes      []string
	minPass     int
	now         func() time.Time
	log         *slog.Logger

	// mu covers every read, decide and write, so a reset cannot cross a
	// sign-in and two first passwords cannot both win.
	mu sync.Mutex
	// hearing lets Hooks.Password take one password at a time.
	hearing sync.Mutex
	// noPassword is whether no account has a password, which opens the app
	// unless Config.Closed keeps it closed.
	noPassword atomic.Bool
	noSignIn   atomic.Bool
	// byService is whether a sign-in service an admin added is on, which
	// closes the app without a password.
	byService atomic.Bool
	imported  time.Time

	argon    chan struct{}
	dummy    string
	limits   *limits
	steps    *steps
	reset    resetState
	logs     logState
	endMu    sync.Mutex
	endFails map[string]time.Time
	used     usedChallenges
	tickets  tickets

	handler http.Handler
	stop    chan struct{}
	done    sync.WaitGroup
}

var domainRE = regexp.MustCompile(`^[a-z][a-z0-9]{1,31}$`)

// Open checks cfg, runs nothing it does not need to, and returns the
// sign-in. A store it cannot read is an error, so a broken store never looks
// like an app without a password.
func Open(cfg Config) (*Auth, error) {
	if cfg.Store == nil || cfg.Seal == nil {
		return nil, errors.New("signin: Config needs a Store and a Seal")
	}
	if !domainRE.MatchString(string(cfg.Domain)) {
		return nil, fmt.Errorf("signin: domain %q must be lower-case letters and digits", cfg.Domain)
	}
	a := &Auth{cfg: cfg, d: string(cfg.Domain), now: cfg.Now, log: cfg.Logger, roles: cfg.Roles, scopes: cfg.Scopes, minPass: cfg.MinPassword}
	if a.now == nil {
		a.now = time.Now
	}
	if a.log == nil {
		a.log = slog.Default()
	}
	if len(a.roles) == 0 {
		a.roles = []string{"admin"}
	}
	if len(a.scopes) == 0 {
		a.scopes = []string{"read", "all"}
	}
	if a.minPass == 0 {
		a.minPass = 12
	}
	if a.cfg.Name == "" {
		a.cfg.Name = a.d
	}
	if a.cfg.Base != "" {
		var ok bool
		if a.fixedBase, ok = basePath(a.cfg.Base); !ok {
			return nil, fmt.Errorf("signin: base %q is not a path", a.cfg.Base)
		}
	}
	if a.cfg.TokenPrefix == "" {
		a.cfg.TokenPrefix = defaultPrefix(a.d)
	}
	if !token.ValidPrefix(a.cfg.TokenPrefix) {
		return nil, fmt.Errorf("signin: token prefix %q must be 2 to 8 lower-case letters", a.cfg.TokenPrefix)
	}
	if err := distinct("role", a.roles); err != nil {
		return nil, err
	}
	a.serviceRole = cmp.Or(cfg.ServiceRole, a.roles[0])
	if !slices.Contains(a.roles, a.serviceRole) {
		return nil, fmt.Errorf("signin: the service role %q is not one of the roles", a.serviceRole)
	}
	if err := distinct("scope", a.scopes); err != nil {
		return nil, err
	}
	if cfg.PinnedPassword.Hash != "" && !cfg.Owner {
		return nil, errors.New("signin: a pinned password needs an app with Owner")
	}
	dummy, err := password.Hash(a.passwordInput("not a password"))
	if err != nil {
		return nil, err
	}
	a.dummy = dummy
	a.argon = make(chan struct{}, min(4, max(2, runtime.GOMAXPROCS(0))))
	a.limits = newLimits()
	a.steps = newSteps()
	a.logs.last = map[string]logMark{}
	a.endFails = map[string]time.Time{}

	ctx := context.Background()
	if err := a.start(ctx); err != nil {
		return nil, err
	}
	a.runEndings(ctx)
	a.handler = a.routes()
	a.stop = make(chan struct{})
	a.done.Go(a.endLoop)
	if len(cfg.Services) > 0 {
		a.done.Go(a.recogniseServices)
	}
	return a, nil
}

// Close stops the package's background work.
func (a *Auth) Close() error {
	if a.stop != nil {
		select {
		case <-a.stop:
		default:
			close(a.stop)
		}
		a.done.Wait()
	}
	return nil
}

// Anyone reports whether nobody can sign in, so every visitor is admin.
func (a *Auth) Anyone() bool {
	return a.noPassword.Load() && !a.byService.Load() && (a.cfg.Closed == nil || !a.cfg.Closed())
}

// NoSignIn reports whether an admin turned the sign-in off. The app then lets
// everyone in as its owner while the password stays set, and only a visitor
// who signed in changes the ways in.
func (a *Auth) NoSignIn() bool { return a.noSignIn.Load() && !a.Anyone() }

// From returns the visitor Guard found for the request of ctx.
func From(ctx context.Context) (Visitor, bool) {
	f, ok := ctx.Value(ctxKey{}).(*found)
	if !ok || !f.ok {
		return Visitor{}, false
	}
	return f.v, true
}

// Mint runs mint, the making of a new lasting way in such as a key of the
// app's own, when the visitor of r signed in moments ago. It holds the lock
// a reset waits for, so nothing minted slips past a reset that runs at the
// same time. It returns ErrNotFresh when the visitor has to sign in again.
// mint may not call NewCodes, which waits for that lock.
func (a *Auth) Mint(r *http.Request, mint func() error) error {
	f := a.foundIn(r)
	if !a.fresh(f) {
		return ErrNotFresh
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if f.v.Via != ViaAnyone {
		if _, err := a.stillValid(r.Context(), f); err != nil {
			return ErrNotFresh
		}
	} else if !a.Anyone() {
		return ErrNotFresh
	}
	return mint()
}

func (a *Auth) start(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	var m meta
	err := a.load(ctx, kindMeta, metaID, &m)
	check := a.macHex("keycheck", "")
	switch {
	case errors.Is(err, ErrNotFound):
		m = meta{Version: 1, Created: a.now(), KeyCheck: check}
		docs, err := a.importAll(ctx, &m)
		if err != nil {
			return err
		}
		if err := a.cfg.Store.Apply(ctx, append(docs, a.doc(kindMeta, metaID, m))...); err != nil {
			return fmt.Errorf("signin: %w", err)
		}
	case err != nil:
		return fmt.Errorf("signin: reading the store: %w", err)
	case m.KeyCheck == "":
		m.KeyCheck = check
		if err := a.cfg.Store.Apply(ctx, a.doc(kindMeta, metaID, m)); err != nil {
			return fmt.Errorf("signin: %w", err)
		}
	case !equal(m.KeyCheck, check):
		return errors.New("signin: the store was written with another seal key")
	}
	a.imported = m.Imported
	if err := a.pin(ctx); err != nil {
		return err
	}
	if err := a.pinPassword(ctx, &m); err != nil {
		return err
	}
	s, err := a.settings(ctx)
	if err != nil {
		return fmt.Errorf("signin: reading the store: %w", err)
	}
	a.noSignIn.Store(s.NoSignIn)
	return a.refreshOpen(ctx)
}

// pinPassword ends the owner's sessions when the pinned password is another
// than at the last start, since a new one is how an operator locks out
// whoever knew the old. A pinned password closes an app without an owner by
// making one. The caller holds mu.
func (a *Auth) pinPassword(ctx context.Context, m *meta) error {
	mark := ""
	if a.cfg.PinnedPassword.Hash != "" {
		mark = a.macHex("pinned", a.cfg.PinnedPassword.Hash)
	}
	if equal(m.Pinned, mark) {
		return nil
	}
	m.Pinned = mark
	docs := []Doc{a.doc(kindMeta, metaID, *m)}
	acc, err := a.owner(ctx)
	switch {
	case err == nil:
		acc.Epoch++
		docs = append(docs, a.endingsOf(acc, EndPassword)...)
		docs = append(docs, a.doc(kindAccount, acc.ID, acc))
	case !errors.Is(err, ErrNotFound):
		return fmt.Errorf("signin: reading the store: %w", err)
	case mark != "":
		if acc, err = a.newOwner(ctx, a.roles[0]); err != nil {
			return err
		}
		docs = append(docs, a.doc(kindAccount, acc.ID, acc))
	}
	if err := a.cfg.Store.Apply(ctx, docs...); err != nil {
		return fmt.Errorf("signin: %w", err)
	}
	return nil
}

// refreshOpen works out from the store whether anyone can sign in. The
// caller holds mu.
func (a *Auth) refreshOpen(ctx context.Context) error {
	accounts, err := a.accounts(ctx)
	if err != nil {
		return fmt.Errorf("signin: reading the store: %w", err)
	}
	open := true
	for _, acc := range accounts {
		if acc.hasPassword() {
			open = false
		}
	}
	a.noPassword.Store(open)
	all, err := a.services(ctx)
	if err != nil {
		return fmt.Errorf("signin: reading the store: %w", err)
	}
	on := false
	for _, s := range all {
		if s.On && !s.Pinned {
			on = true
		}
	}
	a.byService.Store(on)
	if a.Anyone() {
		return nil
	}
	stale, err := a.openTokens(ctx)
	if err != nil || len(stale) == 0 {
		return err
	}
	if owner, err := a.owner(ctx); err == nil {
		stale = append(stale, a.ending(owner.ID, EndFirstPassword, false))
	}
	return a.cfg.Store.Apply(ctx, stale...)
}

func defaultPrefix(domain string) string {
	var b []byte
	for i := 0; i < len(domain) && len(b) < 8; i++ {
		if c := domain[i]; c >= 'a' && c <= 'z' {
			b = append(b, c)
		}
	}
	if len(b) < 2 {
		return "tok"
	}
	return string(b)
}

func distinct(what string, list []string) error {
	seen := map[string]bool{}
	for _, s := range list {
		if s == "" || seen[s] {
			return fmt.Errorf("signin: %s %q is empty or given twice", what, s)
		}
		seen[s] = true
	}
	return nil
}
