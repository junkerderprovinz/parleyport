package group

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/relay"
)

// yggRelayServer runs a relay that also takes links to its Yggdrasil nodes.
func yggRelayServer(t *testing.T) string {
	t.Helper()
	r := relay.New()
	mux := http.NewServeMux()
	mux.Handle("GET /relay/connect", r)
	mux.HandleFunc("GET /relay/bridge", r.ServeBridge)
	mux.HandleFunc("GET /relay/ygg", r.ServeYggdrasil)
	srv := httptest.NewServer(mux)
	t.Cleanup(r.Close)
	t.Cleanup(srv.CloseClientConnections)
	t.Cleanup(srv.Close)
	return srv.URL + "/relay/connect"
}

// Neither instance takes direct calls on its network, and the relay carries
// no answer of that size, so only Yggdrasil can bring it.
func TestMembersOnAnOwnRelayReachEachOtherOverYggdrasil(t *testing.T) {
	url := yggRelayServer(t)
	s := setup{relay: url, noListener: true, maxRelay: 1 << 10}
	a, b := open(t, "alpha", s), open(t, "bravo", s)
	waitFor(t, "both on the relay", func() bool { return a.g.RelayConnected() && b.g.RelayConnected() })
	meet(t, a, b)
	size := strconv.Itoa(64 << 10)
	deadline := time.Now().Add(30 * time.Second)
	for {
		status, body, err := call(t, a, b, http.MethodGet, "/api/size/"+size, nil)
		if err == nil && status == http.StatusOK && len(body) == 64<<10 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no answer over Yggdrasil: %d, %d bytes, %v", status, len(body), err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// The project relay serves Yggdrasil too, within the same limits as its
// bridges.
func TestMembersOnTheProjectRelayLinkUpOverYggdrasil(t *testing.T) {
	s := setup{relay: yggRelayServer(t), project: true, noListener: true}
	a, b := open(t, "alpha", s), open(t, "bravo", s)
	waitFor(t, "both on the relay", func() bool { return a.g.RelayConnected() && b.g.RelayConnected() })
	meet(t, a, b)
	waitFor(t, "each knowing the other's Yggdrasil address", func() bool {
		return a.g.wideOf(b.id) != "" && b.g.wideOf(a.id) != ""
	})
}

func TestAGroupWithoutARelayRunsNoYggdrasilNode(t *testing.T) {
	a := open(t, "alpha", setup{})
	if a.g.node() != nil {
		t.Error("a group without a relay started a Yggdrasil node")
	}
}

// A node, its stack and its UDP port cost something, and a relay from before
// Yggdrasil never links one.
func TestAGroupOnAnOwnRelayWithoutNodesRunsNone(t *testing.T) {
	a := open(t, "alpha", setup{relay: relayServer(t)})
	waitFor(t, "alpha on the relay", a.g.RelayConnected)
	time.Sleep(time.Second)
	if a.g.node() != nil || a.g.punchPort() != nil {
		t.Error("a group whose relay offers no Yggdrasil started a node")
	}
}

// yggPair opens alpha and bravo on an own relay with Yggdrasil nodes and no
// way to each other on the network, bravo answering stream calls.
func yggPair(t *testing.T) (a, b *node, served *atomic.Int32) {
	t.Helper()
	served = &atomic.Int32{}
	url := yggRelayServer(t)
	a = open(t, "alpha", setup{relay: url, noListener: true})
	b = open(t, "bravo", setup{relay: url, noListener: true, stream: streamRoutes(served)})
	waitFor(t, "both on the relay", func() bool { return a.g.RelayConnected() && b.g.RelayConnected() })
	meet(t, a, b)
	waitFor(t, "each knowing the other's Yggdrasil address", func() bool {
		return a.g.wideOf(b.id) != "" && b.g.wideOf(a.id) != ""
	})
	return a, b, served
}

func TestAStreamGoesOverYggdrasilWithoutTheNetwork(t *testing.T) {
	a, b, _ := yggPair(t)
	const size = 3<<20 + 7
	status, got, err := stream(t, a, b, "/backup/"+strconv.Itoa(size))
	if err != nil || status != http.StatusOK || !bytes.Equal(got, backupOf(size)) {
		t.Fatalf("a stream of %d bytes over Yggdrasil = %d, %d bytes, %v", size, status, len(got), err)
	}
}

// A member whose node is gone, as on a version without one, still gets its
// answers through the relay, and the other side gives up on its address at
// once instead of waiting for it.
func TestAMemberWithoutANodeIsReachedThroughTheRelay(t *testing.T) {
	a, b, _ := yggPair(t)
	b.g.stopYggdrasil()
	start := time.Now()
	status, body, err := call(t, a, b, http.MethodPost, "/api/echo", []byte("still here"))
	if err != nil || status != http.StatusOK || string(body) != "still here" {
		t.Fatalf("a call to a member without a node = %d %q %v", status, body, err)
	}
	if took := time.Since(start); took > callTimeout/2 {
		t.Errorf("the call took %s, as if it waited for the Yggdrasil address", took)
	}
	status, body, err = call(t, b, a, http.MethodPost, "/api/echo", []byte("and back"))
	if err != nil || status != http.StatusOK || string(body) != "and back" {
		t.Fatalf("a call from a member without a node = %d %q %v", status, body, err)
	}
}

// A member asked for its Yggdrasil address while it has no link answers
// without one, and tells it once its link is up rather than a tick later.
func TestAMemberAskedBeforeItsLinkTellsItsAddressOnceUp(t *testing.T) {
	a, b, _ := yggPair(t)
	b.g.stopYggdrasil()
	a.g.mu.Lock()
	delete(a.g.wide, b.id)
	delete(a.g.wideAsked, b.id)
	a.g.mu.Unlock()
	a.g.poke()
	// A greeting still out to bravo's old address holds alpha's loop for up
	// to a call's timeout before it asks.
	asked := func() bool {
		a.g.mu.Lock()
		defer a.g.mu.Unlock()
		return !a.g.wideAsked[b.id].IsZero() || a.g.wide[b.id] != ""
	}
	for deadline := time.Now().Add(callTimeout + 5*time.Second); !asked(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("alpha never asked bravo for its address")
		}
	}
	if a.g.wideOf(b.id) != "" {
		t.Skip("bravo linked again before alpha asked")
	}
	waitFor(t, "alpha to hear bravo's address", func() bool { return a.g.wideOf(b.id) != "" })
}

// Links that end before they count must not leave a waiter behind each.
func TestLinksThatEndAtOnceLeaveOneWaiterForTheLink(t *testing.T) {
	a := open(t, "alpha", setup{})
	before := runtime.NumGoroutine()
	for range 50 {
		a.g.linkedUp()
	}
	time.Sleep(50 * time.Millisecond)
	if grew := runtime.NumGoroutine() - before; grew > 1 {
		t.Errorf("%d goroutines wait for a link that %d attempts started, want one", grew, 50)
	}
}

func TestALinkThatEndsSoonIsTriedAgainLaterEachTime(t *testing.T) {
	wait := linkRetry
	for range 3 {
		next := relinkWait(wait, time.Second)
		if next <= wait {
			t.Fatalf("after a link of a second the wait went from %s to %s, want longer", wait, next)
		}
		wait = next
	}
	if got := relinkWait(linkRetryMax, time.Second); got != linkRetryMax {
		t.Errorf("the wait grew to %s, want at most %s", got, linkRetryMax)
	}
	if got := relinkWait(linkRetryMax, time.Hour); got != linkRetry {
		t.Errorf("after a link of an hour the wait is %s, want %s", got, linkRetry)
	}
}
