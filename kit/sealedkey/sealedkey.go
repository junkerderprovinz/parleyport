// Package sealedkey keeps an app's key in a file beside its data, sealed so
// that a copy of the folder alone opens nothing.
//
// The same machine opens the file by itself, so the app starts its scheduled
// work after a restart without anyone signing in. Moved to another machine,
// the file opens with a password of the app or with a recovery code, and is
// sealed to the new machine from then on. Until there is a password, or where the
// machine has nothing to seal to, the key stays readable in the file and State
// says so.
package sealedkey

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/junkerderprovinz/parleyport/kit/internal/rename"
)

// KeySize is the length of an app's key in bytes.
const KeySize = 32

// codeCount is how many recovery codes there are at a time.
const codeCount = 5

const version = 1

var (
	// ErrLocked is returned while neither the machine, a password nor a
	// recovery code has opened the key.
	ErrLocked = errors.New("sealedkey: the key is locked")
	// ErrWrong is returned for a secret that is neither a password nor a
	// recovery code of the key.
	ErrWrong = errors.New("sealedkey: the secret does not open the key")
	// ErrNoPassword is returned for recovery codes while there is no password
	// they could stand in for.
	ErrNoPassword = errors.New("sealedkey: recovery codes need a password first")
)

// Options is what an app gives Open.
type Options struct {
	// Path is the key's file.
	Path string
	// Machine returns secrets that stay on this machine and do not travel with
	// the folder, any one of which opens the key. Nil is MachineIDs. An app
	// with a system key store returns a secret it keeps there.
	Machine func() []string
	// Sole lets Machine be the only way in, for a secret in a system key store.
	// Otherwise the key stays readable until there is a password, since a new
	// mainboard would lose it.
	Sole bool
	// Adopt is the key of an install that has had one so far, taken over while
	// there is no file. Empty draws a new key.
	Adopt []byte
}

// Box holds the key of one install.
type Box struct {
	path    string
	machine []string
	sole    bool

	mu   sync.Mutex
	key  []byte
	file file
}

// State is what an app shows about its key.
type State struct {
	// Locked is set until Unlock succeeds on a machine that cannot open the
	// key by itself.
	Locked bool
	// Readable is set while the key lies unsealed in the file.
	Readable bool
	// Recoverable is set while a password opens the key on another machine. An
	// app seals what nobody can do without only then.
	Recoverable bool
	// Codes is how many recovery codes are left.
	Codes int
}

type file struct {
	Version int `json:"version"`
	// Key is the key itself while it is not sealed.
	Key       []byte          `json:"key,omitempty"`
	Machine   *seal           `json:"machine,omitempty"`
	Passwords map[string]seal `json:"passwords,omitempty"`
	Codes     *seal           `json:"codes,omitempty"`
	// Check tells the right key from another one.
	Check []byte `json:"check,omitempty"`
	// SealedTo tells whether Machine still fits the identifiers of the
	// machine. The key goes into it, so it says nothing about them to
	// anybody else.
	SealedTo []byte `json:"sealedTo,omitempty"`
}

// Open reads the key's file, or makes it with a new key. A box the machine
// cannot open comes back locked and without an error. Two processes must not
// make the file at the same time, so an app that can start twice takes a lock
// of its own around Open.
func Open(o Options) (*Box, error) {
	if o.Machine == nil {
		o.Machine = MachineIDs
	}
	b := &Box{path: o.Path, machine: o.Machine(), sole: o.Sole}
	raw, err := os.ReadFile(o.Path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return b, b.create(o.Adopt)
	case err != nil:
		return nil, fmt.Errorf("sealedkey: %w", err)
	}
	if err := json.Unmarshal(raw, &b.file); err != nil {
		return nil, fmt.Errorf("sealedkey: read %s: %w", o.Path, err)
	}
	if b.file.Version != version {
		return nil, fmt.Errorf("sealedkey: %s has version %d, and this app reads version %d", o.Path, b.file.Version, version)
	}
	if b.file.Key != nil {
		if len(b.file.Key) != KeySize {
			return nil, fmt.Errorf("sealedkey: %s holds a key of %d bytes", o.Path, len(b.file.Key))
		}
		b.key = b.file.Key
		if !b.seals(b.file) {
			return b, nil
		}
		return b, b.change(func(*file) error { return nil })
	}
	if b.file.Machine != nil {
		b.key, _ = b.file.Machine.open("machine", b.machine...)
	}
	if b.key != nil {
		// The key is open either way, and the next start or password tries
		// again.
		_ = b.renew()
	}
	return b, nil
}

// renew seals the key to the machine as it is, so replacing its disks one
// after the other never locks it.
func (b *Box) renew() error {
	if !b.seals(b.file) || hmac.Equal(b.file.SealedTo, b.sealedTo()) {
		return nil
	}
	return b.change(func(*file) error { return nil })
}

func (b *Box) sealedTo() []byte {
	return mac(b.key, "machine|"+strings.Join(slices.Sorted(slices.Values(b.machine)), "|"))
}

func mac(key []byte, text string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte("sealedkey|" + text))
	return h.Sum(nil)
}

func (b *Box) create(adopt []byte) error {
	switch len(adopt) {
	case 0:
		b.key = make([]byte, KeySize)
		if _, err := rand.Read(b.key); err != nil {
			return fmt.Errorf("sealedkey: %w", err)
		}
	case KeySize:
		b.key = slices.Clone(adopt)
	default:
		return fmt.Errorf("sealedkey: the key to take over has %d bytes, not %d", len(adopt), KeySize)
	}
	b.file.Version = version
	return b.change(func(*file) error { return nil })
}

// Key returns the key, or ErrLocked.
func (b *Box) Key() ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.key == nil {
		return nil, ErrLocked
	}
	return slices.Clone(b.key), nil
}

// State returns what an app shows about the key.
func (b *Box) State() State {
	b.mu.Lock()
	defer b.mu.Unlock()
	return State{Locked: b.key == nil, Readable: b.file.Key != nil, Recoverable: b.file.recoverable(), Codes: b.file.codes()}
}

func (f file) codes() int {
	if f.Codes == nil {
		return 0
	}
	return len(f.Codes.Boxes)
}

func (f file) recoverable() bool { return len(f.Passwords) > 0 }

// seals reports whether the key of f is sealed to the machine.
func (b *Box) seals(f file) bool {
	return len(b.machine) > 0 && (b.sole || f.recoverable())
}

// Unlock opens the key with a password or a recovery code and seals it to this
// machine. A recovery code opens it once.
func (b *Box) Unlock(secret string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.key != nil {
		return nil
	}
	for _, name := range slices.Sorted(maps.Keys(b.file.Passwords)) {
		s := b.file.Passwords[name]
		if key, at := s.open(passwordLabel(name), secret); at >= 0 {
			b.key = key
			return b.keep(func(*file) error { return nil })
		}
	}
	if code := NormalCode(secret); code != "" && b.file.Codes != nil {
		if key, at := b.file.Codes.open("code", code); at >= 0 {
			b.key = key
			return b.keep(func(f *file) error { f.dropCode(at); return nil })
		}
	}
	return ErrWrong
}

// UseCode uses up a recovery code while the key is open, for an app that takes
// one in place of the password. A password is ErrWrong here.
func (b *Box) UseCode(secret string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.key == nil {
		return ErrLocked
	}
	code := NormalCode(secret)
	if code == "" || b.file.Codes == nil {
		return ErrWrong
	}
	_, at := b.file.Codes.open("code", code)
	if at < 0 {
		return ErrWrong
	}
	return b.change(func(f *file) error { f.dropCode(at); return nil })
}

func (f *file) dropCode(at int) {
	if len(f.Codes.Boxes) == 1 {
		f.Codes = nil
		return
	}
	left := *f.Codes
	left.Boxes = slices.Delete(slices.Clone(left.Boxes), at, at+1)
	f.Codes = &left
}

// UnlockKey opens the box with the key itself, for somebody who kept a copy of
// it, and seals it to this machine. Another key is ErrWrong. A file without a
// check value cannot tell, which is ErrLocked, until its machine or a password
// has opened it once.
func (b *Box) UnlockKey(key []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.key != nil:
		if !hmac.Equal(b.key, key) {
			return ErrWrong
		}
		return nil
	case b.file.Check == nil:
		return ErrLocked
	case len(key) != KeySize || !hmac.Equal(b.file.Check, mac(key, "check")):
		return ErrWrong
	}
	b.key = slices.Clone(key)
	return b.keep(func(*file) error { return nil })
}

// keep writes what Unlock changed, and locks the key again where that fails.
func (b *Box) keep(edit func(*file) error) error {
	err := b.change(edit)
	if err != nil {
		b.key = nil
	}
	return err
}

// SetPassword seals the key with the password of account as well. An app calls
// it with every password somebody sets or signs in with, since it keeps no
// password itself. One the key already opens with changes no password.
func (b *Box) SetPassword(account, password string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.key == nil {
		return ErrLocked
	}
	label := passwordLabel(account)
	if s, ok := b.file.Passwords[account]; ok {
		if _, at := s.open(label, password); at >= 0 {
			return b.renew()
		}
	}
	return b.change(func(f *file) error {
		s, err := newSeal(b.key, label, password)
		if err != nil {
			return err
		}
		f.Passwords = maps.Clone(f.Passwords)
		if f.Passwords == nil {
			f.Passwords = map[string]seal{}
		}
		f.Passwords[account] = *s
		return nil
	})
}

// RemovePassword takes the seal of an account away whose password is gone. The
// recovery codes go with the last one.
func (b *Box) RemovePassword(account string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.key == nil {
		return ErrLocked
	}
	if _, ok := b.file.Passwords[account]; !ok {
		return nil
	}
	return b.change(func(f *file) error {
		f.Passwords = maps.Clone(f.Passwords)
		delete(f.Passwords, account)
		if len(f.Passwords) == 0 {
			f.Codes = nil
		}
		return nil
	})
}

// NewCodes returns fresh recovery codes in place of the ones so far. They are
// shown once and kept nowhere.
func (b *Box) NewCodes() ([]string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.key == nil:
		return nil, ErrLocked
	case !b.file.recoverable():
		return nil, ErrNoPassword
	}
	codes, plain := make([]string, codeCount), make([]string, codeCount)
	for i := range codes {
		codes[i] = newCode()
		plain[i] = NormalCode(codes[i])
	}
	err := b.change(func(f *file) error {
		s, err := newSeal(b.key, "code", plain...)
		f.Codes = s
		return err
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// DropCodes ends every recovery code.
func (b *Box) DropCodes() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	switch {
	case b.key == nil:
		return ErrLocked
	case b.file.Codes == nil:
		return nil
	}
	return b.change(func(f *file) error { f.Codes = nil; return nil })
}

// CodesLeft is how many recovery codes are unused.
func (b *Box) CodesLeft() int { return b.State().Codes }

// change writes the file with edit applied and takes it over once it is in
// place.
func (b *Box) change(edit func(*file) error) error {
	next := b.file
	if err := edit(&next); err != nil {
		return err
	}
	next.Key, next.Machine, next.SealedTo = nil, nil, nil
	next.Check = mac(b.key, "check")
	if !b.seals(next) {
		next.Key = b.key
	} else {
		s, err := newSeal(b.key, "machine", b.machine...)
		if err != nil {
			return err
		}
		next.Machine, next.SealedTo = s, b.sealedTo()
	}
	if err := write(b.path, next); err != nil {
		return err
	}
	b.file = next
	return nil
}

func write(path string, f file) error {
	raw, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return fmt.Errorf("sealedkey: %w", err)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".key-*")
	if err != nil {
		return fmt.Errorf("sealedkey: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(raw)
	if err == nil {
		err = tmp.Sync()
	}
	if closed := tmp.Close(); err == nil {
		err = closed
	}
	if err == nil {
		err = rename.File(tmp.Name(), path)
	}
	if err != nil {
		return fmt.Errorf("sealedkey: %w", err)
	}
	// Makes the rename durable where a folder can be synced.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func passwordLabel(account string) string { return "password|" + account }

// codeAlphabet leaves out the letters and digits that look alike.
const (
	codeAlphabet = "abcdefghjkmnpqrstuvwxyz23456789"
	codeLen      = 20
	codeGroup    = 5
)

func newCode() string {
	raw := make([]byte, 0, codeLen)
	buf := make([]byte, 1)
	for len(raw) < codeLen {
		_, _ = rand.Read(buf)
		// Bytes past the last whole round would favour the first letters.
		if int(buf[0]) < 256-256%len(codeAlphabet) {
			raw = append(raw, codeAlphabet[int(buf[0])%len(codeAlphabet)])
		}
	}
	var groups []string
	for part := range slices.Chunk(raw, codeGroup) {
		groups = append(groups, string(part))
	}
	return strings.Join(groups, "-")
}

// NormalCode returns the one spelling of a recovery code, however somebody
// typed it, or "" for what cannot be one. An app that locks something of its
// own with the codes takes it as the secret.
func NormalCode(code string) string {
	code = strings.ToLower(strings.NewReplacer(" ", "", "-", "").Replace(code))
	if len(code) != codeLen || strings.Trim(code, codeAlphabet) != "" {
		return ""
	}
	return code
}
