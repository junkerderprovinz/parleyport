// Package rename puts a finished file in the place of another.
package rename

import (
	"errors"
	"io/fs"
	"os"
	"runtime"
	"time"
)

// patience is how long File waits for a file somebody else has open.
const patience = 3 * time.Second

// File moves from onto to. Windows refuses while a virus scanner or a reader
// holds either file, which is over soon.
func File(from, to string) error {
	err := os.Rename(from, to)
	for until := time.Now().Add(patience); err != nil && runtime.GOOS == "windows" && !errors.Is(err, fs.ErrNotExist) && time.Now().Before(until); {
		time.Sleep(20 * time.Millisecond)
		err = os.Rename(from, to)
	}
	return err
}
