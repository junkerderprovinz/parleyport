package group

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/junkerderprovinz/parleyport/kit/relay"
)

// bridgingRelay is a relay that takes bridges as well as members.
func bridgingRelay(t *testing.T) string {
	t.Helper()
	s := relay.New()
	mux := http.NewServeMux()
	mux.Handle("GET /relay/connect", s)
	mux.HandleFunc("GET /relay/bridge", s.ServeBridge)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.CloseClientConnections)
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestAStreamCrossesTheRelayWhenNoDirectRouteExists(t *testing.T) {
	url := bridgingRelay(t)
	var served atomic.Int32
	a := open(t, "alpha", setup{relay: url})
	b := open(t, "bravo", setup{relay: url, stream: streamRoutes(&served)})
	waitFor(t, "alpha to see bravo", func() bool { _, ok := memberOf(a.g, b.id); return ok })
	meet(t, a, b)

	const size = 3<<20 + 4321
	status, got, err := stream(t, a, b, "/backup/"+strconv.Itoa(size))
	if err != nil || status != http.StatusOK || !bytes.Equal(got, backupOf(size)) {
		t.Fatalf("a stream over the bridge = %d, %d bytes, %v", status, len(got), err)
	}
	if _, got, err := stream(t, a, b, "/whoami"); err != nil || string(got) != a.id {
		t.Errorf("bravo's stream over the bridge saw %q, %v, want alpha", got, err)
	}
	status, got, err = stream(t, a, b, "/refuse")
	if err != nil || status != http.StatusConflict || string(got) != `{"error":"busy_backing_up"}` {
		t.Errorf("a refusal over the bridge = %d %q %v", status, got, err)
	}
}

func TestAnUploadCrossesTheRelayWhenNoDirectRouteExists(t *testing.T) {
	url := bridgingRelay(t)
	k := &keeper{}
	a := open(t, "alpha", setup{relay: url})
	b := open(t, "bravo", setup{relay: url, upload: k.routes()})
	waitFor(t, "alpha to see bravo", func() bool { _, ok := memberOf(a.g, b.id); return ok })
	meet(t, a, b)

	const size = 3<<20 + 4321
	data := backupOf(size)
	status, got, err := upload(t, a, b, "/restore", bytes.NewReader(data), size)
	sum := sha256.Sum256(data)
	if err != nil || status != http.StatusOK || string(got) != hex.EncodeToString(sum[:]) {
		t.Fatalf("an upload over the bridge = %d %q %v", status, got, err)
	}
}
