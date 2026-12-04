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
