package group

import (
	"net/http"
	"testing"
)

func TestMembersOnAnOwnRelayPunchADirectLink(t *testing.T) {
	a, b, _ := yggPair(t)
	waitFor(t, "a direct link between alpha and bravo", func() bool {
		a.g.mu.Lock()
		da := a.g.direct[b.id]
		a.g.mu.Unlock()
		b.g.mu.Lock()
		db := b.g.direct[a.id]
		b.g.mu.Unlock()
		return da && db
	})
	if a.g.node().Links() != 2 || b.g.node().Links() != 2 {
		t.Errorf("links: alpha %d, bravo %d, want the relay and each other", a.g.node().Links(), b.g.node().Links())
	}
	status, body, err := call(t, a, b, http.MethodPost, "/api/echo", []byte("past the relay"))
	if err != nil || status != http.StatusOK || string(body) != "past the relay" {
		t.Fatalf("a call over the punched link = %d %q %v", status, body, err)
	}
}

func TestMembersShowTheirPunchedLink(t *testing.T) {
	a, b, _ := yggPair(t)
	linked := func(g *node, id string) bool {
		for _, m := range g.g.Members() {
			if m.ID == id {
				return m.Linked
			}
		}
		return false
	}
	waitFor(t, "alpha and bravo listing each other as linked", func() bool {
		return linked(a, b.id) && linked(b, a.id)
	})
}

func TestLearningAnAddressLooksForADirectLinkAtOnce(t *testing.T) {
	g := &Group{wide: map[string]string{}, kick: make(chan struct{}, 1), stirred: make(chan struct{}, 1)}
	g.noteWide("bravo", "http://[200:1234::1]:80")
	select {
	case <-g.kick:
	default:
		t.Fatal("the group waits for its next tick")
	}
	g.noteWide("bravo", "http://[200:1234::1]:80")
	select {
	case <-g.kick:
		t.Fatal("an address the group knew woke it again")
	default:
	}
}
