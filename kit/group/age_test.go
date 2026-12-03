package group

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"sync"
	"testing"

	"github.com/junkerderprovinz/parleyport/kit/lan"
	"github.com/junkerderprovinz/parleyport/kit/relay"
)

// watchCalls puts a proxy in front of b's direct address, lists it as b's on
// a's network and records every call that passes, still sealed.
func watchCalls(t *testing.T, a, b *node) func() [][]byte {
	t.Helper()
	target, _ := url.Parse(b.srv.URL)
	proxy := httputil.NewSingleHostReverseProxy(target)
	var mu sync.Mutex
	var seen [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req relay.ProxyRequest
		if json.Unmarshal(body, &req) == nil {
			mu.Lock()
			seen = append(seen, req.Sealed)
			mu.Unlock()
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	a.g.lan.Observe(tagged(a.g, lan.Peer{ID: b.id, Name: "bravo", URL: srv.URL, Deployment: "container"}))
	return func() [][]byte {
		mu.Lock()
		defer mu.Unlock()
		return append([][]byte(nil), seen...)
	}
}

func sealedWithAge(sealed []byte) bool {
	return bytes.HasPrefix(sealed, []byte("age-encryption.org/v1\n"))
}

func TestACallGoesToTheMemberAloneOnceItsRecipientIsKnown(t *testing.T) {
	a, b := onOneNetwork(t, setup{})
	meet(t, a, b)
	if a.g.recipients.For(b.id) == nil {
		t.Fatal("alpha did not learn bravo's recipient from its answers")
	}
	seen := watchCalls(t, a, b)
	if id := whoami(t, a, b); id != a.id {
		t.Fatalf("bravo's app saw %q, want alpha", id)
	}
	calls := seen()
	if len(calls) == 0 {
		t.Fatal("no call passed the proxy")
	}
	if !sealedWithAge(calls[len(calls)-1]) {
		t.Error("the call went under the frame key though bravo's recipient was known")
	}
}

func TestAMemberKeepsTheRecipientsItLearnedAcrossARestart(t *testing.T) {
	a, b := onOneNetwork(t, setup{})
	meet(t, a, b)
	if err := a.g.Close(); err != nil {
		t.Fatal(err)
	}
	again := openGroup(t, a, setup{store: a.store})
	if again.recipients.For(b.id) == nil {
		t.Fatal("bravo's recipient was lost with the restart")
	}
}
