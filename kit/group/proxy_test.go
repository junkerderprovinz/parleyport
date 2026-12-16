package group

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/internal/sockstest"
)

func TestOpenRefusesARelayProxyItCannotUse(t *testing.T) {
	good := func() Config {
		return Config{Domain: testDomain, Secret: testSecret, Identity: identity(t, "alpha"), Store: &memStore{},
			Relay: RelayOwn, RelayURL: "http://relay.onion", RelayProxy: "socks5h://127.0.0.1:9050"}
	}
	for name, change := range map[string]func(*Config){
		"an http proxy":     func(c *Config) { c.RelayProxy = "http://127.0.0.1:8080" },
		"no scheme":         func(c *Config) { c.RelayProxy = "127.0.0.1:9050" },
		"no port":           func(c *Config) { c.RelayProxy = "socks5://127.0.0.1" },
		"no host":           func(c *Config) { c.RelayProxy = "socks5://:9050" },
		"a port past 2^16":  func(c *Config) { c.RelayProxy = "socks5://127.0.0.1:70000" },
		"the project relay": func(c *Config) { c.Relay, c.RelayURL = RelayProject, "" },
		"no relay":          func(c *Config) { c.Relay, c.RelayURL = RelayOff, "" },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := good()
			change(&cfg)
			if g, err := Open(cfg, appRoutes()); err == nil {
				_ = g.Close()
				t.Fatal("Open took it")
			}
		})
	}
	for _, proxy := range []string{"socks5h://127.0.0.1:9050", "socks5://tor:9050", "socks5://user:secret@[::1]:1080"} {
		cfg := good()
		cfg.RelayProxy = proxy
		g, err := Open(cfg, appRoutes())
		if err != nil {
			t.Fatalf("relay proxy %s: %v", proxy, err)
		}
		_ = g.Close()
	}
}

// hiddenRelay serves a relay with Yggdrasil nodes behind a proxy that alone
// knows where relay.onion is, and returns the relay's address under that name.
func hiddenRelay(t *testing.T) (string, *sockstest.Proxy) {
	t.Helper()
	u, err := url.Parse(yggRelayServer(t))
	if err != nil {
		t.Fatal(err)
	}
	proxy := sockstest.Start(t)
	proxy.Route("relay.onion:80", u.Host)
	return "http://relay.onion" + u.Path, proxy
}

// Neither instance takes direct calls on its network, so whatever reaches
// the other goes over the relay or Yggdrasil, through the proxy.
func TestMembersBehindARelayProxyLinkUpOverYggdrasilAndPunchNothing(t *testing.T) {
	relayURL, proxy := hiddenRelay(t)
	s := setup{relay: relayURL, proxy: proxy.URL("socks5h"), noListener: true}
	a, b := open(t, "alpha", s), open(t, "bravo", s)
	waitFor(t, "both on the relay", func() bool { return a.g.RelayConnected() && b.g.RelayConnected() })
	meet(t, a, b)
	waitFor(t, "each knowing the other's Yggdrasil address", func() bool {
		return a.g.wideOf(b.id) != "" && b.g.wideOf(a.id) != ""
	})
	size := strconv.Itoa(64 << 10)
	status, body, err := call(t, a, b, http.MethodGet, "/api/size/"+size, nil)
	if err != nil || status != http.StatusOK || len(body) != 64<<10 {
		t.Fatalf("a call over Yggdrasil = %d, %d bytes, %v", status, len(body), err)
	}
	for _, n := range []*node{a, b} {
		if n.g.punchPort() != nil {
			t.Errorf("%s opened a port to punch from and map on the gateway", n.name)
		}
		if links := n.g.node().Links(); links != 1 {
			t.Errorf("%s runs %d links, want the relay's alone", n.name, links)
		}
	}
	for _, target := range proxy.Asked() {
		if target != "relay.onion:80" {
			t.Errorf("the proxy was asked for %q, want only the relay", target)
		}
	}
}

// A member that names an address beyond the network is called there through
// the proxy too, by the name it gave.
func TestAMembersAddressBeyondTheNetworkIsCalledThroughTheRelayProxy(t *testing.T) {
	relayURL, proxy := hiddenRelay(t)
	b := open(t, "bravo", setup{relay: relayURL, proxy: proxy.URL("socks5h"), wide: "http://bravo.onion"})
	proxy.Route("bravo.onion:80", strings.TrimPrefix(b.srv.URL, "http://"))
	a := open(t, "alpha", setup{relay: relayURL, proxy: proxy.URL("socks5h"), noListener: true})
	waitFor(t, "both on the relay", func() bool { return a.g.RelayConnected() && b.g.RelayConnected() })
	meet(t, a, b)
	deadline := time.Now().Add(10 * time.Second)
	for !slices.Contains(proxy.Asked(), "bravo.onion:80") {
		if time.Now().After(deadline) {
			t.Fatalf("alpha never called bravo at its own address; the proxy was asked for %v", proxy.Asked())
		}
		_, _, _ = call(t, a, b, http.MethodPost, "/api/echo", []byte("hello"))
		time.Sleep(50 * time.Millisecond)
	}
	if m, ok := memberOf(a.g, b.id); !ok || !m.Direct {
		t.Errorf("alpha does not list bravo as reached at its own address: %+v", m)
	}
}
