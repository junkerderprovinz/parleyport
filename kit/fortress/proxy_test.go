package fortress

import (
	"strings"
	"testing"

	"github.com/junkerderprovinz/parleyport/kit/internal/sockstest"
)

// The fortress, the app's pairing and the fortress on the phrase before each
// keep a relay connection of their own, and the proxy alone knows where the
// relay is.
func TestEveryGroupOfAFortressReachesItsRelayThroughTheRelayProxy(t *testing.T) {
	proxy := sockstest.Start(t)
	proxy.Route("relay.onion:80", strings.TrimPrefix(relayServer(t), "http://"))
	n := open(t, "alpha", "alpha-1", setup{})
	if err := n.f.Close(); err != nil {
		t.Fatal(err)
	}
	n.f = reopen(t, n, setup{relay: "http://relay.onion", proxy: proxy.URL("socks5h"), secret: []byte("another phrase.."), moved: testSecret})
	waitFor(t, "every group on the relay", func() bool {
		return n.f.RelayConnected() && n.f.Pairing().RelayConnected() && n.f.old != nil && n.f.old.RelayConnected()
	})
	for _, target := range proxy.Asked() {
		if target != "relay.onion:80" {
			t.Errorf("the proxy was asked for %q, want only the relay", target)
		}
	}
}
