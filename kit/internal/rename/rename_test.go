package rename

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAReaderOfTheOldFileOnlyDelaysIt(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "new"), filepath.Join(dir, "old")
	for _, path := range []string{from, to} {
		if err := os.WriteFile(path, []byte(filepath.Base(path)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reader, err := os.Open(to)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(200*time.Millisecond, func() { _ = reader.Close() })
	if err := File(from, to); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(to); err != nil || string(raw) != "new" {
		t.Errorf("the file holds %q, %v", raw, err)
	}
}

func TestAMissingFileIsReportedAtOnce(t *testing.T) {
	dir := t.TempDir()
	start := time.Now()
	if err := File(filepath.Join(dir, "gone"), filepath.Join(dir, "old")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err = %v", err)
	}
	if took := time.Since(start); took > patience/2 {
		t.Errorf("it took %s", took)
	}
}
