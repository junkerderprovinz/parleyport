package relay

import (
	"io"
	"net/url"
	"testing"
	"time"

	"github.com/junkerderprovinz/parleyport/kit/internal/sockstest"
)

// hiddenRelay is the name the members in these tests know their relay by. It
// resolves nowhere, as an onion address does, so a member reaches the relay
// only by leaving the name to the proxy.
const hiddenRelay = "relay.onion:80"

// proxiedMembers starts alpha and bravo on the relay at addr, reached through
// a proxy under scheme that alone knows where hiddenRelay is.
func proxiedMembers(t *testing.T, addr, scheme string) (alpha, bravo *Client, proxy *sockstest.Proxy) {
	t.Helper()
	proxy = sockstest.Start(t)
	proxy.Route(hiddenRelay, addr)
	through, err := url.Parse(proxy.URL(scheme))
	if err != nil {
		t.Fatal(err)
	}
	start := func(id string) *Client {
		c, err := NewClient(ClientOptions{
			URL:      "http://" + hiddenRelay,
			Key:      bridgeKey,
			FrameKey: testFrameKey,
			Signing:  testSigning,
			Self:     Announce{InstanceID: id, Name: id, Deployment: "desktop"},
			Identity: identities[id],
			Proxy:    through,
		})
		if err != nil {
			t.Fatalf("new client %s: %v", id, err)
		}
		c.minBackoff, c.maxBackoff = testBackoff, 4*testBackoff
		c.Start()
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	alpha, bravo = start(alphaID), start(bravoID)
	waitFor(t, "both members on the relay", func() bool {
		return len(alpha.Siblings()) == 1 && len(bravo.Siblings()) == 1
	})
	return alpha, bravo, proxy
}

// onlyAskedForTheRelay fails the test unless the proxy was asked for the
// relay at least want times, by its name and for nothing else.
func onlyAskedForTheRelay(t *testing.T, proxy *sockstest.Proxy, want int) {
	t.Helper()
	asked := proxy.Asked()
	if len(asked) < want {
		t.Errorf("the proxy was asked %d times, want at least %d", len(asked), want)
	}
	for _, target := range asked {
		if target != hiddenRelay {
			t.Errorf("the proxy was asked for %q, want only %q", target, hiddenRelay)
		}
	}
}

func TestMembersReachTheirRelayThroughAProxyThatResolvesItsName(t *testing.T) {
	for _, scheme := range []string{"socks5", "socks5h"} {
		t.Run(scheme, func(t *testing.T) {
			_, _, proxy := proxiedMembers(t, bridgeRelayOn(t, New()), scheme)
			onlyAskedForTheRelay(t, proxy, 2)
		})
	}
}

func TestABridgeGoesThroughTheProxy(t *testing.T) {
	alpha, bravo, proxy := proxiedMembers(t, bridgeRelayOn(t, New()), "socks5h")
	before := len(proxy.Asked())
	served, calling := bridged(t, alpha, bravo, newToken(t))
	go func() { _, _ = calling.Write([]byte("hidden")) }()
	got := make([]byte, 6)
	if _, err := io.ReadFull(served, got); err != nil || string(got) != "hidden" {
		t.Fatalf("read on the serving end = %q, %v", got, err)
	}
	onlyAskedForTheRelay(t, proxy, before+2)
}

func TestAYggdrasilLinkGoesThroughTheProxy(t *testing.T) {
	alpha, bravo, proxy := proxiedMembers(t, yggRelayOn(t, New()), "socks5h")
	before := len(proxy.Asked())
	c, _ := echoOver(t, alpha, bravo)
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadFull(c, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
	onlyAskedForTheRelay(t, proxy, before+4)
}
