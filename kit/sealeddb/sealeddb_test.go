package sealeddb_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ncruces/go-sqlite3"

	"github.com/junkerderprovinz/parleyport/kit/sealeddb"
)

const secretName = "/photos/surprise party.jpg"

var (
	key = bytes.Repeat([]byte{7}, sealeddb.KeySize)
	wal = []string{"journal_mode=WAL"}
)

func open(t *testing.T, path string, key []byte) *sealeddb.DB {
	t.Helper()
	db, err := sealeddb.Open(t.Context(), path, sealeddb.Options{Key: key, Pragmas: wal})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func exec(t *testing.T, db *sealeddb.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func fill(t *testing.T, db *sealeddb.DB) {
	t.Helper()
	exec(t, db, `CREATE TABLE files (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL)`)
	exec(t, db, `CREATE INDEX files_name ON files (name)`)
	for i := range 500 {
		exec(t, db, `INSERT INTO files (name) VALUES (?)`, fmt.Sprint(secretName, i))
	}
	exec(t, db, `PRAGMA user_version = 4`)
}

func count(t *testing.T, db *sealeddb.DB) (n int) {
	t.Helper()
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM files WHERE name LIKE ?`, secretName+"%").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// leaks names the files in dir that hold a file name or SQLite's header in
// the clear.
func leaks(t *testing.T, dir string) (found []string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(raw, []byte(secretName)) || bytes.HasPrefix(raw, []byte("SQLite format 3")) {
			found = append(found, e.Name())
		}
	}
	return found
}

func TestNothingInTheFolderReadsInTheClear(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history #1 100%.db")
	db := open(t, path, key)
	fill(t, db)
	if got := leaks(t, filepath.Dir(path)); got != nil {
		t.Errorf("readable while open: %v", got)
	}
	_ = db.Close()
	if got := leaks(t, filepath.Dir(path)); got != nil {
		t.Errorf("readable once closed: %v", got)
	}
	if n := count(t, open(t, path, key)); n != 500 {
		t.Errorf("%d rows after opening again, want 500", n)
	}
}

func TestAnotherKeyIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	db := open(t, path, key)
	fill(t, db)
	_ = db.Close()
	for name, wrong := range map[string][]byte{"another key": bytes.Repeat([]byte{8}, sealeddb.KeySize), "no key": nil} {
		if _, err := sealeddb.Open(t.Context(), path, sealeddb.Options{Key: wrong}); !errors.Is(err, sealeddb.ErrKey) {
			t.Errorf("%s: %v, want ErrKey", name, err)
		}
	}
	if n := count(t, open(t, path, key)); n != 500 {
		t.Errorf("%d rows afterwards, want 500", n)
	}
}

func TestAPlainDatabaseIsTakenOver(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	plain := open(t, path, nil)
	fill(t, plain)
	_ = plain.Close()
	if leaks(t, filepath.Dir(path)) == nil {
		t.Fatal("without a key the database should be readable")
	}

	db := open(t, path, key)
	if n := count(t, db); n != 500 {
		t.Errorf("%d rows, want 500", n)
	}
	var version, next int
	if err := db.QueryRowContext(t.Context(), `PRAGMA user_version`).Scan(&version); err != nil || version != 4 {
		t.Errorf("user_version is %d (%v), want 4", version, err)
	}
	exec(t, db, `DELETE FROM files WHERE id = 500`)
	if err := db.QueryRowContext(t.Context(), `INSERT INTO files (name) VALUES ('x') RETURNING id`).Scan(&next); err != nil || next != 501 {
		t.Errorf("the next id is %d (%v), want 501", next, err)
	}
	_ = db.Close()
	if got := leaks(t, filepath.Dir(path)); got != nil {
		t.Errorf("readable afterwards: %v", got)
	}
	if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
		t.Errorf("left behind: %v", entries)
	}
}

func TestAnEncryptedDatabaseGoesBackToTheClear(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	plain := open(t, path, nil)
	fill(t, plain)
	_ = plain.Close()
	for _, clear := range []bool{false, true, true, false} {
		db, err := sealeddb.Open(t.Context(), path, sealeddb.Options{Key: key, Clear: clear})
		if err != nil {
			t.Fatalf("clear %v: %v", clear, err)
		}
		if n := count(t, db); n != 500 {
			t.Errorf("clear %v: %d rows, want 500", clear, n)
		}
		_ = db.Close()
		if got := leaks(t, filepath.Dir(path)); (got != nil) != clear {
			t.Errorf("clear %v: readable files are %v", clear, got)
		}
	}
}

func TestAnOpenDatabaseIsSealedWhileItIsWrittenTo(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	db, err := sealeddb.Open(t.Context(), path, sealeddb.Options{Key: key, Clear: true, Pragmas: wal})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	fill(t, db)

	stop := make(chan struct{})
	var wrote int
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := db.ExecContext(t.Context(), `INSERT INTO files (name) VALUES (?)`, secretName); err != nil {
				t.Errorf("write %d: %v", wrote, err)
				return
			}
			wrote++
		}
	})
	for _, clear := range []bool{false, true, false} {
		if err := db.Reseal(t.Context(), clear); err != nil {
			t.Fatalf("clear %v: %v", clear, err)
		}
	}
	close(stop)
	wg.Wait()
	if n := count(t, db); n != 500+wrote {
		t.Errorf("%d rows, want %d", n, 500+wrote)
	}
	_ = db.Close()
	if found := leaks(t, filepath.Dir(path)); found != nil {
		t.Errorf("readable files are left: %v", found)
	}
}

func TestADatabaseWithARunningReaderStaysInItsForm(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	db, err := sealeddb.Open(t.Context(), path, sealeddb.Options{Key: key, Clear: true, Pragmas: wal})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	fill(t, db)
	rows, err := db.QueryContext(t.Context(), `SELECT name FROM files`)
	if err != nil {
		t.Fatal(err)
	}
	rows.Next()
	soon, cancel := context.WithTimeout(t.Context(), sealeddb.BusyForTests)
	defer cancel()
	if err := db.Reseal(soon, false); err == nil {
		t.Error("the database was replaced under a reader")
	}
	_ = rows.Close()
	if n := count(t, db); n != 500 {
		t.Errorf("%d rows, want 500", n)
	}
	if err := db.Reseal(t.Context(), false); err != nil {
		t.Errorf("once the reader is done: %v", err)
	}
}

func TestAConnectionThatHasNotQueriedYetKeepsTheDatabaseInItsForm(t *testing.T) {
	db, err := sealeddb.Open(t.Context(), filepath.Join(t.TempDir(), "a.db"), sealeddb.Options{Key: key, Clear: true, Pragmas: wal})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	fill(t, db)
	if err := db.Reseal(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	conn, err := db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	soon, cancel := context.WithTimeout(t.Context(), sealeddb.BusyForTests)
	defer cancel()
	if err := db.Reseal(soon, true); err == nil {
		t.Error("the database was replaced under an open connection")
	}
	if _, err := conn.ExecContext(t.Context(), `INSERT INTO files (name) VALUES (?)`, secretName); err != nil {
		t.Errorf("write on the open connection: %v", err)
	}
	_ = conn.Close()
	if n := count(t, db); n != 501 {
		t.Errorf("%d rows, want 501", n)
	}
}

func TestRowsStillInTheLogAreTakenOver(t *testing.T) {
	dir := t.TempDir()
	from := open(t, filepath.Join(dir, "a.db"), nil)
	fill(t, from)
	// A copy taken while the app runs is what a crash leaves behind.
	path := filepath.Join(t.TempDir(), "a.db")
	for _, suffix := range []string{"", "-wal"} {
		raw, err := os.ReadFile(filepath.Join(dir, "a.db") + suffix)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+suffix, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, open(t, path, key)); n != 500 {
		t.Errorf("%d rows, want 500", n)
	}
}

func TestADatabaseInUseChangesItsFormLater(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	old := open(t, path, nil)
	fill(t, old)
	second := open(t, path, key)
	exec(t, second, `INSERT INTO files (name) VALUES (?)`, secretName)
	exec(t, old, `INSERT INTO files (name) VALUES (?)`, secretName)
	_ = old.Close()
	if err := second.Reseal(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if n := count(t, second); n != 502 {
		t.Errorf("%d rows, want 502", n)
	}
	_ = second.Close()
	if found := leaks(t, filepath.Dir(path)); found != nil {
		t.Errorf("readable files are left: %v", found)
	}
}

func TestSeveralStartsTakeItOverOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	plain := open(t, path, nil)
	fill(t, plain)
	_ = plain.Close()
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			db, err := sealeddb.Open(t.Context(), path, sealeddb.Options{Key: key, Pragmas: wal})
			if err != nil {
				t.Error(err)
				return
			}
			defer func() { _ = db.Close() }()
			if _, err := db.ExecContext(t.Context(), `INSERT INTO files (name) VALUES (?)`, secretName); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := count(t, open(t, path, key)); n != 506 {
		t.Errorf("%d rows, want 506", n)
	}
}

func TestADamagedDatabaseStaysAsItIs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	plain := open(t, path, nil)
	fill(t, plain)
	exec(t, plain, `PRAGMA wal_checkpoint(TRUNCATE)`)
	_ = plain.Close()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 4096; i < 3*4096; i++ {
		raw[i] = 0xff
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := sealeddb.Open(t.Context(), path, sealeddb.Options{Key: key}); err == nil {
		t.Fatal("a damaged database was taken over")
	}
	// The first 100 bytes are SQLite's header, which leaving WAL mode writes.
	if after, _ := os.ReadFile(path); len(after) < 100 || !bytes.Equal(after[100:], raw[100:]) {
		t.Error("the damaged file changed")
	}
}

func TestACopyGoesOutWithOrWithoutAKey(t *testing.T) {
	dir := t.TempDir()
	db := open(t, filepath.Join(dir, "a.db"), key)
	fill(t, db)
	for name, k := range map[string][]byte{"plain.db": nil, "sealed.db": bytes.Repeat([]byte{9}, sealeddb.KeySize)} {
		dest := filepath.Join(t.TempDir(), name)
		if err := db.Copy(t.Context(), dest, k); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := leaks(t, filepath.Dir(dest)); (got == nil) != (k != nil) {
			t.Errorf("%s: readable files are %v", name, got)
		}
		if n := count(t, open(t, dest, k)); n != 500 {
			t.Errorf("%s: %d rows, want 500", name, n)
		}
	}
}

func TestAnErrorKeepsTheKeyToItself(t *testing.T) {
	dir := t.TempDir()
	db := open(t, filepath.Join(dir, "a.db"), key)
	fill(t, db)
	err := db.Copy(t.Context(), filepath.Join(dir, "missing", "copy.db"), key)
	if err == nil {
		t.Fatal("the copy went into a folder that is not there")
	}
	if strings.Contains(err.Error(), "hexkey") || !strings.Contains(err.Error(), "copy.db") {
		t.Errorf("err = %v", err)
	}
	if !errors.Is(err, sqlite3.CANTOPEN) {
		t.Errorf("the reason is lost: %v", err)
	}
}

func TestACopyACrashLeftBehindGoesAtTheNextOpen(t *testing.T) {
	for name, o := range map[string]sealeddb.Options{"sealed": {Key: key}, "in the clear": {Key: key, Clear: true}, "without a key": {}} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "a.db")
			db, err := sealeddb.Open(t.Context(), path, o)
			if err != nil {
				t.Fatal(err)
			}
			fill(t, db)
			_ = db.Close()
			if err := os.WriteFile(path+".converted", []byte("half a copy"), 0o600); err != nil {
				t.Fatal(err)
			}
			if db, err = sealeddb.Open(t.Context(), path, o); err != nil {
				t.Fatal(err)
			}
			if n := count(t, db); n != 500 {
				t.Errorf("%d rows, want 500", n)
			}
			_ = db.Close()
			if entries, _ := os.ReadDir(filepath.Dir(path)); len(entries) != 1 {
				t.Errorf("left behind: %v", entries)
			}
		})
	}
}

func TestACopyWithoutItsDatabaseStays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	if err := os.WriteFile(path+".converted", []byte("all there is"), 0o600); err != nil {
		t.Fatal(err)
	}
	db := open(t, path, key)
	_ = db.Close()
	if _, err := os.Stat(path + ".converted"); err != nil {
		t.Error(err)
	}
}

func TestAReaderOfTheFileOnlyDelaysTheConversion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.db")
	plain := open(t, path, nil)
	fill(t, plain)
	_ = plain.Close()
	scanner, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(time.Second, func() { _ = scanner.Close() })
	db := open(t, path, key)
	if n := count(t, db); n != 500 {
		t.Errorf("%d rows, want 500", n)
	}
	_ = db.Close()
	if found := leaks(t, filepath.Dir(path)); found != nil {
		t.Errorf("readable files are left: %v", found)
	}
}
