// Package sealeddb opens SQLite databases that are encrypted with an app's
// key, so a copy of its folder gives away no file names and no history.
//
// A database that lies in the clear is encrypted the first time it is opened
// with a key, and Options.Clear takes it back. The encryption hides what is in
// a database and does not notice when somebody changes the file.
package sealeddb

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"database/sql"
	sqldriver "database/sql/driver"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ncruces/go-sqlite3"
	"github.com/ncruces/go-sqlite3/driver"
	_ "github.com/ncruces/go-sqlite3/vfs/adiantum" // the encrypting file layer

	"github.com/junkerderprovinz/parleyport/kit/internal/rename"
)

// KeySize is the length of an app's key in bytes.
const KeySize = 32

// keyLabel keeps the databases' key apart from everything else an app derives
// from its own.
const keyLabel = "parleyport sealeddb v1"

const busyTimeout = 10 * time.Second

// takeoverTimeout is how long Open waits for a database it has to convert.
const takeoverTimeout = time.Second

// ErrKey is returned for a database that was encrypted with another key, or
// that is no SQLite database at all, which nothing can tell apart.
var ErrKey = errors.New("sealeddb: the key does not open the database")

// Options says how Open opens a database.
type Options struct {
	// Key is the app's key. Without one the database is in the clear.
	Key []byte
	// Clear keeps the database in the clear and decrypts one that is not.
	Clear bool
	// Pragmas apply to every connection, such as "journal_mode=WAL".
	Pragmas []string
}

// DB is an open database whose form Reseal can change.
type DB struct {
	*sql.DB
	conns *connector
}

// Open opens the database at path, making it where there is none and
// converting it where o asks for the other form. One that is open elsewhere
// keeps its form until the next Open or Reseal.
func Open(ctx context.Context, path string, o Options) (*DB, error) {
	hexKey, err := deriveKey(o.Key)
	if err != nil {
		return nil, err
	}
	dropLeftover(ctx, path)
	conns := &connector{path: path, hexKey: hexKey, clear: o.Clear, pragmas: o.Pragmas}
	if hexKey != "" {
		done, err := isAs(path, o.Clear)
		if err != nil {
			return nil, fmt.Errorf("sealeddb: open %s: %w", path, err)
		}
		if !done {
			// Held until the first connection is up, so no other start
			// replaces the file under a database that stays in its form.
			unlock, err := lock(ctx, path+".converting")
			if err != nil {
				return nil, fmt.Errorf("sealeddb: convert %s: %w", path, err)
			}
			defer unlock()
			err = convert(ctx, path, hexKey, o.Clear, takeoverTimeout)
			if errors.Is(err, sqlite3.BUSY) {
				conns.clear = !o.Clear
			} else if err != nil {
				return nil, fmt.Errorf("sealeddb: convert %s: %w", path, err)
			}
		}
	}
	db := &DB{DB: sql.OpenDB(conns), conns: conns}
	if _, err := db.ExecContext(ctx, `SELECT count(*) FROM sqlite_schema`); err != nil {
		_ = db.Close()
		if errors.Is(err, sqlite3.NOTADB) {
			return nil, fmt.Errorf("%w: %s", ErrKey, path)
		}
		return nil, fmt.Errorf("sealeddb: open %s: %w", path, err)
	}
	return db, nil
}

// Reseal encrypts the open database, or takes it back to the clear. Queries
// that come in meanwhile wait, and one that goes on for longer than the busy
// timeout leaves the database as it was, with an error. The database has to be
// in WAL mode, where every open connection holds a lock on the file.
func (d *DB) Reseal(ctx context.Context, clear bool) error {
	c := d.conns
	if c.hexKey == "" {
		return errors.New("sealeddb: the database was opened without a key")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.clear == clear {
		return nil
	}
	d.SetMaxIdleConns(0)
	defer d.SetMaxIdleConns(idleConns)
	unlock, err := lock(ctx, c.path+".converting")
	if err != nil {
		return fmt.Errorf("sealeddb: convert %s: %w", c.path, err)
	}
	defer unlock()
	if err := convert(ctx, c.path, c.hexKey, clear, busyTimeout); err != nil {
		return fmt.Errorf("sealeddb: convert %s: %w", c.path, err)
	}
	c.clear = clear
	return nil
}

// idleConns is what database/sql keeps open by default.
const idleConns = 2

// connector opens the connections of a DB in the form the file has.
type connector struct {
	path, hexKey string
	pragmas      []string

	mu    sync.RWMutex
	clear bool
}

func (c *connector) Driver() sqldriver.Driver { return &driver.SQLite{} }

func (c *connector) Connect(ctx context.Context) (sqldriver.Conn, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	hexKey := c.hexKey
	if c.clear {
		hexKey = ""
	}
	inner, err := (&driver.SQLite{}).OpenConnector(uri(c.path, layer(hexKey)))
	if err != nil {
		return nil, err
	}
	conn, err := inner.Connect(ctx)
	if err != nil {
		return nil, err
	}
	raw := conn.(driver.Conn).Raw()
	err = prepare(raw, hexKey, c.pragmas)
	if err == nil {
		// Switching a file to WAL mode leaves it without a lock until the first
		// read, and Reseal would replace it under this connection.
		err = raw.Exec(`SELECT count(*) FROM sqlite_schema`)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// Copy writes a consistent copy of the database to dest, which must not exist
// yet, encrypted with key or in the clear without one.
func (d *DB) Copy(ctx context.Context, dest string, key []byte) error {
	hexKey, err := deriveKey(key)
	if err != nil {
		return err
	}
	if err := vacuumInto(ctx, d.DB, dest, hexKey); err != nil {
		return fmt.Errorf("sealeddb: copy to %s: %w", dest, err)
	}
	return nil
}

func deriveKey(key []byte) (string, error) {
	switch len(key) {
	case 0:
		return "", nil
	case KeySize:
		derived, err := hkdf.Key(sha256.New, key, nil, keyLabel, KeySize)
		return hex.EncodeToString(derived), err
	}
	return "", fmt.Errorf("sealeddb: the key has %d bytes, not %d", len(key), KeySize)
}

func open(path, hexKey string, pragmas ...string) (*sql.DB, error) {
	return driver.Open(uri(path, layer(hexKey)), func(c *sqlite3.Conn) error { return prepare(c, hexKey, pragmas) })
}

func prepare(c *sqlite3.Conn, hexKey string, pragmas []string) error {
	// The key has to be there before anything reads the file.
	if hexKey != "" {
		if err := c.Exec(`PRAGMA hexkey='` + hexKey + `'`); err != nil {
			return err
		}
	}
	if err := c.BusyTimeout(busyTimeout); err != nil {
		return err
	}
	for _, p := range pragmas {
		if err := c.Exec(`PRAGMA ` + p); err != nil {
			return err
		}
	}
	return nil
}

// layer is SQLite's name for what reads and writes the file.
func layer(hexKey string) url.Values {
	if hexKey == "" {
		return url.Values{"vfs": {"os"}}
	}
	return url.Values{"vfs": {"adiantum"}}
}

func uri(path string, query url.Values) string {
	path = filepath.ToSlash(path)
	if strings.HasPrefix(path, "//") {
		// SQLite takes what follows two slashes for a host.
		path = "//" + path
	}
	return "file:" + (&url.URL{Path: path}).EscapedPath() + "?" + query.Encode()
}

func vacuumInto(ctx context.Context, db *sql.DB, dest, hexKey string) error {
	query := layer(hexKey)
	if hexKey != "" {
		query.Set("hexkey", hexKey)
	}
	if _, err := db.ExecContext(ctx, `VACUUM INTO ?`, uri(dest, query)); err != nil {
		return copyError{err: err, query: "?" + query.Encode()}
	}
	return nil
}

// copyError leaves the query of the copy's address out of err, which SQLite
// repeats with the key in it. It has no Unwrap, since that would hand out err.
type copyError struct {
	err   error
	query string
}

func (e copyError) Error() string { return strings.ReplaceAll(e.err.Error(), e.query, "") }

func (e copyError) Is(target error) bool { return errors.Is(e.err, target) }

// convert replaces the database by a copy that is in the clear or encrypted
// with hexKey. The one it replaces goes only after the copy has been read back
// in full. It waits up to wait for others that use the database, and the
// caller holds the lock.
func convert(ctx context.Context, path, hexKey string, clear bool, wait time.Duration) error {
	// Another start may have done it while this one waited.
	done, err := isAs(path, clear)
	if err != nil || done {
		return err
	}
	next := converted(path)
	if err := os.Remove(next); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	from, to := "", hexKey
	if clear {
		from, to = hexKey, ""
	}
	if err := convertInto(ctx, path, from, next, to, wait); err != nil {
		_ = os.Remove(next)
		if errors.Is(err, sqlite3.NOTADB) {
			return ErrKey
		}
		return err
	}
	if err := rename.File(next, path); err != nil {
		_ = os.Remove(next)
		return err
	}
	return nil
}

// converted is where the copy that replaces path is written.
func converted(path string) string { return path + ".converted" }

// dropLeftover removes the copy a crash left beside path, which can be a
// readable one of a database that stays encrypted. Where that fails, the next
// Open tries again.
func dropLeftover(ctx context.Context, path string) {
	for _, file := range []string{converted(path), path} {
		if _, err := os.Stat(file); err != nil {
			return
		}
	}
	unlock, err := lock(ctx, path+".converting")
	if err != nil {
		return
	}
	defer unlock()
	_ = os.Remove(converted(path))
}

func convertInto(ctx context.Context, path, pathKey, next, nextKey string, wait time.Duration) error {
	// The exclusive lock fails while another program has the database open,
	// which would go on writing to the file that is about to go. Leaving WAL
	// mode folds the log into the file.
	from, err := open(path, pathKey, fmt.Sprintf("busy_timeout=%d", wait.Milliseconds()), "locking_mode=EXCLUSIVE", "journal_mode=DELETE")
	if err != nil {
		return err
	}
	defer func() { _ = from.Close() }()
	from.SetMaxOpenConns(1)
	for _, q := range []string{`BEGIN EXCLUSIVE`, `COMMIT`} {
		if _, err := from.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	if err := vacuumInto(ctx, from, next, nextKey); err != nil {
		return err
	}
	to, err := open(next, nextKey)
	if err != nil {
		return err
	}
	defer func() { _ = to.Close() }()
	if err := same(ctx, from, to); err != nil {
		return err
	}
	f, err := os.OpenFile(next, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return f.Sync()
}

// same reports what the copy to lacks of from.
func same(ctx context.Context, from, to *sql.DB) error {
	var check string
	if err := to.QueryRowContext(ctx, `PRAGMA integrity_check(1)`).Scan(&check); err != nil {
		return err
	}
	if check != "ok" {
		return fmt.Errorf("the copy is damaged: %s", check)
	}
	want, err := rowCounts(ctx, from)
	if err != nil {
		return err
	}
	got, err := rowCounts(ctx, to)
	if err != nil {
		return err
	}
	if want != got {
		return fmt.Errorf("the copy holds %s, not %s", got, want)
	}
	return nil
}

func rowCounts(ctx context.Context, db *sql.DB) (string, error) {
	var query sql.NullString
	err := db.QueryRowContext(ctx, `SELECT group_concat('SELECT ' || quote(name) || ' AS name, count(*) AS n FROM "' || replace(name, '"', '""') || '"', ' UNION ALL ') FROM sqlite_schema WHERE type = 'table'`).Scan(&query)
	if err != nil || !query.Valid {
		return "", err
	}
	var counts sql.NullString
	err = db.QueryRowContext(ctx, `SELECT group_concat(name || ' ' || n, ', ') FROM (SELECT * FROM (`+query.String+`) ORDER BY name)`).Scan(&counts)
	return counts.String, err
}

// lock holds path against every other start until unlock is called. SQLite's
// own file lock does, on every system the apps run on.
func lock(ctx context.Context, path string) (unlock func(), err error) {
	db, err := open(path, "")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `BEGIN EXCLUSIVE`); err != nil {
		_ = db.Close()
		return nil, err
	}
	return func() {
		_ = db.Close()
		_ = os.Remove(path)
	}, nil
}

// isAs reports whether the database at path is in the clear or encrypted as
// asked. A missing or empty one counts as both.
func isAs(path string, clear bool) (bool, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()
	head := make([]byte, 16)
	if _, err := io.ReadFull(f, head); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return true, nil
		}
		return false, err
	}
	return bytes.Equal(head, []byte("SQLite format 3\x00")) == clear, nil
}
