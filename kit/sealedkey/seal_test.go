package sealedkey

import (
	"runtime"
	"runtime/debug"
	"testing"
)

// An app in a small container locks its key with several secrets in a row.
func TestLockingAndOpeningGiveTheirMemoryBack(t *testing.T) {
	held := func() uint64 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return (m.HeapSys - m.HeapReleased) >> 20
	}
	debug.FreeOSMemory()
	before := held()
	s, err := newSeal(make([]byte, KeySize), "test", "one", "two", "three")
	if err != nil {
		t.Fatal(err)
	}
	if key, _ := s.open("test", "three"); key == nil {
		t.Fatal("the last secret does not open the seal")
	}
	if after := held(); after > before+32 {
		t.Errorf("%d MB held after locking and opening, %d MB before", after, before)
	}
}
