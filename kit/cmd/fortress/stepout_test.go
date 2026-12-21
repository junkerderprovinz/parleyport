package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/phrase"
)

func TestAPluginThatStepsOutIsDroppedAndRejoinsWithoutThePhrase(t *testing.T) {
	url := relayServer(t)
	a := openApp(t, url)
	dir := t.TempDir()
	words, err := phrase.Encode(secret)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := cli(t, words+"\n", "join", "-dir", dir, "-app", "watcher", "-name", "tower", "-relay", url); code != 0 {
		t.Fatalf("join: %d %s", code, stderr)
	}
	if code, _, stderr := cli(t, "", "members", "-dir", dir, "-wait", "3s"); code != 0 {
		t.Fatalf("members: %d %s", code, stderr)
	}
	watcher := func() bool {
		for _, m := range a.f.Members() {
			if m.App.ID == "watcher" {
				return true
			}
		}
		return false
	}
	if !watcher() {
		t.Fatal("alpha does not know the plugin")
	}

	if code, _, stderr := cli(t, "", "out", "-dir", dir, "-wait", "3s"); code != 0 {
		t.Fatalf("out: %d %s", code, stderr)
	}
	if watcher() {
		t.Error("alpha still lists the plugin after it stepped out")
	}
	if _, err := os.Stat(filepath.Join(dir, "fortress.json")); err != nil {
		t.Errorf("the membership is gone after stepping out: %v", err)
	}
	if code, _, stderr := cli(t, "", "members", "-dir", dir); code != 4 || !strings.Contains(stderr, "steppedOut") {
		t.Errorf("members while out: %d %s, want 4 and steppedOut", code, stderr)
	}

	// Calls are sealed with the second they leave in, and one sealed in the
	// second of stepping out could be from before it.
	time.Sleep(time.Second)
	if code, _, stderr := cli(t, "", "rejoin", "-dir", dir); code != 0 {
		t.Fatalf("rejoin: %d %s", code, stderr)
	}
	if code, _, stderr := cli(t, "", "members", "-dir", dir, "-wait", "3s"); code != 0 {
		t.Fatalf("members after rejoining: %d %s", code, stderr)
	}
	if !watcher() {
		t.Error("alpha does not list the plugin after it rejoined")
	}
}

func TestAPluginThatSteppedOutCanStillLeave(t *testing.T) {
	url := relayServer(t)
	openApp(t, url)
	dir := t.TempDir()
	words, err := phrase.Encode(secret)
	if err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := cli(t, words+"\n", "join", "-dir", dir, "-app", "watcher", "-name", "tower", "-relay", url); code != 0 {
		t.Fatalf("join: %d %s", code, stderr)
	}
	if code, _, stderr := cli(t, "", "out", "-dir", dir, "-wait", "3s"); code != 0 {
		t.Fatalf("out: %d %s", code, stderr)
	}

	if code, _, stderr := cli(t, "", "leave", "-dir", dir, "-wait", "3s"); code != 0 {
		t.Fatalf("leave while out: %d %s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "fortress.json")); err == nil {
		t.Error("the membership is still there after leaving")
	}
}
