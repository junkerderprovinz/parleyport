package sealedkey

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func on(ids ...string) func() []string { return func() []string { return ids } }

func open(t *testing.T, path string, machine func() []string) *Box {
	t.Helper()
	b, err := Open(Options{Path: path, Machine: machine})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// withPassword is a box on server-one that opens elsewhere as well.
func withPassword(t *testing.T, path string, machine func() []string) *Box {
	t.Helper()
	b := open(t, path, machine)
	if err := b.SetPassword("", "open sesame"); err != nil {
		t.Fatal(err)
	}
	return b
}

func keyOf(t *testing.T, b *Box) []byte {
	t.Helper()
	key, err := b.Key()
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestTheSameMachineOpensTheKeyByItself(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	key := keyOf(t, withPassword(t, path, on("server-one")))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(key))) || bytes.Contains(raw, []byte("server-one")) {
		t.Error("the file gives away the key or the machine")
	}
	b := open(t, path, on("server-one"))
	if !bytes.Equal(keyOf(t, b), key) {
		t.Error("the next start has another key")
	}
	if s := b.State(); s.Locked || s.Readable || !s.Recoverable {
		t.Errorf("state = %+v", s)
	}
}

func TestOneOfTheMachinesDisksIsEnough(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	key := keyOf(t, withPassword(t, path, on("disk-a", "disk-b", "disk-c")))
	if !bytes.Equal(keyOf(t, open(t, path, on("disk-x", "disk-c"))), key) {
		t.Error("the key is lost with two of three disks")
	}
}

func TestAnotherMachineOpensTheKeyWithAPassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	b := open(t, path, on("server-one"))
	key := keyOf(t, b)
	for account, password := range map[string]string{"anna": "open sesame", "ben": "correct horse"} {
		if err := b.SetPassword(account, password); err != nil {
			t.Fatal(err)
		}
	}

	moved := open(t, path, on("server-two"))
	if _, err := moved.Key(); !errors.Is(err, ErrLocked) || !moved.State().Locked {
		t.Fatalf("another machine reads the key: %v", err)
	}
	if err := moved.SetPassword("anna", "mine"); !errors.Is(err, ErrLocked) {
		t.Errorf("a locked key takes a password: %v", err)
	}
	if err := moved.Unlock("wrong"); !errors.Is(err, ErrWrong) {
		t.Errorf("a wrong password = %v", err)
	}
	if err := moved.Unlock("correct horse"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keyOf(t, moved), key) || !bytes.Equal(keyOf(t, open(t, path, on("server-two"))), key) {
		t.Error("the new machine asks again")
	}
	if _, err := open(t, path, on("server-one")).Key(); !errors.Is(err, ErrLocked) {
		t.Error("the old machine still opens the moved folder")
	}
}

func TestOnlyTheLatestPasswordOpensTheKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	b := open(t, path, on("server-one"))
	if err := b.SetPassword("anna", "mine"); err != nil {
		t.Fatal(err)
	}
	for _, password := range []string{"first", "second"} {
		if err := b.SetPassword("", password); err != nil {
			t.Fatal(err)
		}
	}
	if err := open(t, path, on("elsewhere")).Unlock("first"); !errors.Is(err, ErrWrong) {
		t.Errorf("the old password = %v", err)
	}
	if err := b.RemovePassword(""); err != nil {
		t.Fatal(err)
	}
	if err := open(t, path, on("elsewhere")).Unlock("second"); !errors.Is(err, ErrWrong) {
		t.Errorf("a removed password = %v", err)
	}
}

func TestSigningInWithTheSamePasswordLeavesTheFileAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	b := open(t, path, on("server-one"))
	if err := b.SetPassword("", "open sesame"); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if err := b.SetPassword("", "open sesame"); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(path); !bytes.Equal(before, after) {
		t.Error("the file was written again")
	}
}

func TestARecoveryCodeOpensTheKeyOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	b := open(t, path, on("server-one"))
	key := keyOf(t, b)
	if err := b.SetPassword("", "forgotten"); err != nil {
		t.Fatal(err)
	}
	codes, err := b.NewCodes()
	if err != nil || len(codes) != 5 || b.State().Codes != 5 {
		t.Fatalf("codes = %q, %v", codes, err)
	}

	moved := open(t, path, on("server-two"))
	if err := moved.Unlock(" " + strings.ToUpper(codes[3])); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keyOf(t, moved), key) || moved.State().Codes != 4 {
		t.Errorf("state after a code = %+v", moved.State())
	}
	again := open(t, path, on("server-three"))
	if err := again.Unlock(codes[3]); !errors.Is(err, ErrWrong) {
		t.Errorf("a used code = %v", err)
	}
	if _, err := moved.NewCodes(); err != nil {
		t.Fatal(err)
	}
	if err := open(t, path, on("server-three")).Unlock(codes[0]); !errors.Is(err, ErrWrong) {
		t.Errorf("a replaced code = %v", err)
	}
}

func TestACodeIsUsedUpWhileTheKeyIsOpen(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	b := open(t, path, on("server-one"))
	if err := b.SetPassword("", "forgotten"); err != nil {
		t.Fatal(err)
	}
	codes, err := b.NewCodes()
	if err != nil {
		t.Fatal(err)
	}
	if err := b.UseCode("forgotten"); !errors.Is(err, ErrWrong) {
		t.Errorf("the password as a code = %v", err)
	}
	if err := b.UseCode(" " + strings.ToUpper(codes[1])); err != nil {
		t.Fatal(err)
	}
	if err := b.UseCode(codes[1]); !errors.Is(err, ErrWrong) {
		t.Errorf("the same code again = %v", err)
	}
	if n := b.State().Codes; n != 4 {
		t.Errorf("%d codes left, want 4", n)
	}
	moved := open(t, path, on("server-two"))
	if err := moved.UseCode(codes[2]); !errors.Is(err, ErrLocked) {
		t.Errorf("a code for a locked key = %v", err)
	}
	if err := moved.Unlock(codes[1]); !errors.Is(err, ErrWrong) {
		t.Errorf("the used code on another machine = %v", err)
	}
	for _, code := range []string{codes[0], codes[2], codes[3], codes[4]} {
		if err := b.UseCode(code); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.UseCode(codes[0]); !errors.Is(err, ErrWrong) {
		t.Errorf("a code after the last one = %v", err)
	}
}

func TestTheCodesGoWithTheLastPassword(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	b := open(t, path, on("server-one"))
	if _, err := b.NewCodes(); !errors.Is(err, ErrNoPassword) {
		t.Errorf("codes without a password = %v", err)
	}
	for _, account := range []string{"", "anna"} {
		if err := b.SetPassword(account, "open sesame"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := b.NewCodes(); err != nil {
		t.Fatal(err)
	}
	for i, account := range []string{"", "anna"} {
		if err := b.RemovePassword(account); err != nil {
			t.Fatal(err)
		}
		if s := b.State(); (s.Codes == 0) != (i == 1) || s.Recoverable != (i == 0) || s.Readable != (i == 1) {
			t.Errorf("state after %d removed passwords = %+v", i+1, s)
		}
	}
}

func TestEveryCodeCanBeUsedUp(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	b := open(t, path, on("server-one"))
	if err := b.SetPassword("", "forgotten"); err != nil {
		t.Fatal(err)
	}
	codes, err := b.NewCodes()
	if err != nil {
		t.Fatal(err)
	}
	for i, code := range codes {
		moved := open(t, path, on(fmt.Sprint("moved ", i)))
		if err := moved.Unlock(code); err != nil {
			t.Fatal(err)
		}
		if s := moved.State(); s.Codes != len(codes)-1-i || !s.Recoverable {
			t.Errorf("state after code %d = %+v", i+1, s)
		}
	}
	if err := open(t, path, on("moved on")).Unlock("forgotten"); err != nil {
		t.Errorf("the password after the last code = %v", err)
	}
}

func TestTheKeyStaysReadableWhileNothingElseOpensIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	b := open(t, path, on("server-one"))
	key := keyOf(t, b)
	if s := b.State(); !s.Readable || s.Recoverable {
		t.Errorf("state without a password = %+v", s)
	}
	if !bytes.Equal(keyOf(t, open(t, path, on("server-two"))), key) {
		t.Error("a folder without a password is lost on another machine")
	}
	if err := b.SetPassword("", "open sesame"); err != nil {
		t.Fatal(err)
	}
	if s := b.State(); s.Readable || !s.Recoverable {
		t.Errorf("state with a password = %+v", s)
	}
	if err := b.RemovePassword(""); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keyOf(t, open(t, path, on("server-two"))), key) {
		t.Error("without its last password the folder is lost on another machine")
	}
}

func TestASecretTheAppKeepsElsewhereCanBeTheOnlyWayIn(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	for _, id := range []string{"key store", "another key store"} {
		b, err := Open(Options{Path: path, Machine: on(id), Sole: true})
		if err != nil {
			t.Fatal(err)
		}
		if s := b.State(); s.Readable || s.Recoverable || s.Locked != (id != "key store") {
			t.Errorf("%s: state = %+v", id, s)
		}
	}
}

func TestAMachineWithoutAnIdentifierKeepsTheKeyReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	b := withPassword(t, path, on())
	key := keyOf(t, b)
	if !b.State().Readable {
		t.Error("the state hides that the key is readable")
	}
	b = open(t, path, on("server-one"))
	if b.State().Readable || !bytes.Equal(keyOf(t, b), key) {
		t.Error("the key stays readable on a machine that can seal it")
	}
	if _, err := open(t, path, on("server-two")).Key(); !errors.Is(err, ErrLocked) {
		t.Error("the sealed key opens elsewhere")
	}
}

func TestAnInstallKeepsTheKeyItHad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	had := bytes.Repeat([]byte{7}, KeySize)
	for _, adopt := range [][]byte{had, bytes.Repeat([]byte{9}, KeySize)} {
		b, err := Open(Options{Path: path, Machine: on("server-one"), Adopt: adopt})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(keyOf(t, b), had) {
			t.Error("the install lost its key")
		}
	}
	if _, err := Open(Options{Path: filepath.Join(t.TempDir(), "key.json"), Machine: on("server-one"), Adopt: []byte("short")}); err == nil {
		t.Error("a short key is taken over")
	}
}

func TestADamagedFileIsNotReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	for _, body := range []string{"", "{", `{"version":2}`, `{"version":1,"key":"AAAA"}`} {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(Options{Path: path, Machine: on("server-one")}); err == nil {
			t.Errorf("%q opens", body)
		}
		if after, _ := os.ReadFile(path); string(after) != body {
			t.Errorf("%q was replaced", body)
		}
	}
}

func TestAKeyThatCannotBeKeptStaysLocked(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "key.json")
	b := open(t, path, on("server-one"))
	if err := b.SetPassword("", "open sesame"); err != nil {
		t.Fatal(err)
	}
	moved := open(t, path, on("server-two"))
	moved.path = filepath.Join(dir, "gone", "key.json")
	if err := moved.Unlock("open sesame"); err == nil || errors.Is(err, ErrWrong) {
		t.Errorf("an unwritable folder = %v", err)
	}
	if !moved.State().Locked {
		t.Error("the key is open but the next start would not know it")
	}
}

func TestTheSealFollowsTheMachineAsItsPartsChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	key := keyOf(t, withPassword(t, path, on("disk one", "disk two")))
	for _, disks := range [][]string{{"disk two", "disk three"}, {"disk three", "disk four"}, {"disk four"}} {
		if !bytes.Equal(keyOf(t, open(t, path, on(disks...))), key) {
			t.Fatalf("with %v the key is another", disks)
		}
	}
	for _, gone := range []string{"disk one", "disk two", "disk three"} {
		if !open(t, path, on(gone)).State().Locked {
			t.Errorf("%s still opens the key", gone)
		}
	}
}

func TestASealThatFitsTheMachineIsLeftAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	withPassword(t, path, on("disk one", "disk two"))
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := open(t, path, on("disk two", "disk one")).SetPassword("", "open sesame"); err != nil {
		t.Fatal(err)
	}
	if after, err := os.ReadFile(path); err != nil || !bytes.Equal(after, before) {
		t.Errorf("a start wrote the file anew: %v", err)
	}
}

func TestAKnownPasswordRenewsASealTheStartCouldNotWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	b := withPassword(t, path, on("disk one", "disk two"))
	b.machine = []string{"disk two", "disk three"}
	if err := b.SetPassword("", "open sesame"); err != nil {
		t.Fatal(err)
	}
	if open(t, path, on("disk three")).State().Locked {
		t.Error("the new disk does not open the key")
	}
}

func TestTheKeyItselfOpensTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	key := keyOf(t, withPassword(t, path, on("server-one")))

	b := open(t, path, on("server-two"))
	if err := b.UnlockKey(bytes.Repeat([]byte{9}, KeySize)); !errors.Is(err, ErrWrong) {
		t.Errorf("another key: %v", err)
	}
	if !b.State().Locked {
		t.Fatal("another key opened the file")
	}
	if err := b.UnlockKey(key); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(keyOf(t, b), key) {
		t.Error("the key is another")
	}
	if err := b.UnlockKey(bytes.Repeat([]byte{9}, KeySize)); !errors.Is(err, ErrWrong) {
		t.Errorf("another key in an open box: %v", err)
	}
	if open(t, path, on("server-two")).State().Locked {
		t.Error("the machine does not open the key after a restart")
	}
}

func TestAFileThatCannotTellTheKeyStaysLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	b := withPassword(t, path, on("server-one"))
	key := keyOf(t, b)
	older := b.file
	older.Check, older.SealedTo = nil, nil
	if err := write(path, older); err != nil {
		t.Fatal(err)
	}
	moved := open(t, path, on("server-two"))
	if err := moved.UnlockKey(key); !errors.Is(err, ErrLocked) || !moved.State().Locked {
		t.Errorf("err = %v", err)
	}
	open(t, path, on("server-one"))
	if err := open(t, path, on("server-two")).UnlockKey(key); err != nil {
		t.Errorf("after a start on the machine it belongs to: %v", err)
	}
}

func TestDroppedCodesOpenNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key.json")
	b := withPassword(t, path, on("server-one"))
	if err := b.DropCodes(); err != nil {
		t.Errorf("without codes = %v", err)
	}
	codes, err := b.NewCodes()
	if err != nil {
		t.Fatal(err)
	}
	if n := b.CodesLeft(); n != 5 {
		t.Errorf("%d codes left, want 5", n)
	}
	if err := b.DropCodes(); err != nil {
		t.Fatal(err)
	}
	if n := b.CodesLeft(); n != 0 {
		t.Errorf("%d codes left, want none", n)
	}
	moved := open(t, path, on("server-two"))
	if err := moved.Unlock(codes[0]); !errors.Is(err, ErrWrong) {
		t.Errorf("a dropped code = %v", err)
	}
	if err := moved.DropCodes(); !errors.Is(err, ErrLocked) {
		t.Errorf("dropping while locked = %v", err)
	}
}

func TestACodeIsKnownHoweverItIsTyped(t *testing.T) {
	for typed, want := range map[string]string{
		"abcde-fghjk-mnpqr-stuvw":   "abcdefghjkmnpqrstuvw",
		" ABCDE fghjk-MNPQR stuvw ": "abcdefghjkmnpqrstuvw",
		"abcde-fghjk-mnpqr-stuv0":   "",
		"abcde-fghjk":               "",
		"":                          "",
	} {
		if got := NormalCode(typed); got != want {
			t.Errorf("NormalCode(%q) = %q, want %q", typed, got, want)
		}
	}
}
