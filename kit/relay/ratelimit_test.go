package relay

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// testLimiter returns a limiter whose clock the test drives, so a backoff
// can be waited out in nanoseconds instead of minutes.
func testLimiter() (*limiter, func(time.Duration)) {
	now := time.Date(2026, 8, 27, 12, 0, 0, 0, time.UTC)
	l := newLimiter()
	l.now = func() time.Time { return now }
	return l, func(d time.Duration) { now = now.Add(d) }
}

// A person who mistypes a phrase and corrects it is never blocked.
func TestLimiterLetsOccasionalFailuresThrough(t *testing.T) {
	l, _ := testLimiter()
	for i := 0; i < failsBeforeBlock-1; i++ {
		l.fail("198.51.100.7")
		if l.blocked("198.51.100.7") {
			t.Fatalf("blocked after only %d failures, threshold is %d", i+1, failsBeforeBlock)
		}
	}
}

func TestLimiterBlocksAfterThreshold(t *testing.T) {
	l, _ := testLimiter()
	for i := 0; i < failsBeforeBlock; i++ {
		l.fail("198.51.100.7")
	}
	if !l.blocked("198.51.100.7") {
		t.Fatalf("not blocked after %d failures", failsBeforeBlock)
	}
}

func TestLimiterIsPerAddress(t *testing.T) {
	l, _ := testLimiter()
	for i := 0; i < failsBeforeBlock*3; i++ {
		l.fail("198.51.100.7")
	}
	if !l.blocked("198.51.100.7") {
		t.Fatal("the offending address is not blocked")
	}
	if l.blocked("203.0.113.9") {
		t.Fatal("an unrelated address was blocked")
	}
}

func TestLimiterBlockExpires(t *testing.T) {
	l, advance := testLimiter()
	for i := 0; i < failsBeforeBlock; i++ {
		l.fail("198.51.100.7")
	}
	if !l.blocked("198.51.100.7") {
		t.Fatal("not blocked")
	}
	advance(baseBlock + time.Second)
	if l.blocked("198.51.100.7") {
		t.Fatal("still blocked after the first backoff elapsed")
	}
}

func TestLimiterReportsOnlyTheFailureThatStartsABlock(t *testing.T) {
	l, advance := testLimiter()
	for i := 1; i < failsBeforeBlock; i++ {
		if d := l.fail("198.51.100.7"); d != 0 {
			t.Fatalf("failure %d reported a block of %s", i, d)
		}
	}
	if d := l.fail("198.51.100.7"); d != baseBlock {
		t.Fatalf("the failure that crossed the threshold reported %s, want %s", d, baseBlock)
	}

	advance(baseBlock + time.Second)
	if d := l.fail("198.51.100.7"); d != 2*baseBlock {
		t.Fatalf("a failure after the block reported %s, want %s", d, 2*baseBlock)
	}
}

// Each further failure over the threshold costs more than the last, or a
// caller could wait out a fixed penalty forever.
func TestLimiterBackoffGrows(t *testing.T) {
	l, advance := testLimiter()
	for i := 0; i < failsBeforeBlock; i++ {
		l.fail("198.51.100.7")
	}
	first := l.addrs["198.51.100.7"].blockFor

	advance(first + time.Second)
	l.fail("198.51.100.7")
	second := l.addrs["198.51.100.7"].blockFor

	if second <= first {
		t.Fatalf("backoff did not grow: %s then %s", first, second)
	}
}

func TestLimiterBackoffIsCapped(t *testing.T) {
	l, advance := testLimiter()
	for i := 0; i < failsBeforeBlock+40; i++ {
		l.fail("198.51.100.7")
		advance(time.Second)
	}
	if got := l.addrs["198.51.100.7"].blockFor; got > maxBlock {
		t.Fatalf("backoff grew to %s, cap is %s", got, maxBlock)
	}
}

// Otherwise an instance that reconnects a few times during a key change ends
// up locked out afterwards.
func TestLimiterSuccessClearsTheRecord(t *testing.T) {
	l, _ := testLimiter()
	for i := 0; i < failsBeforeBlock-1; i++ {
		l.fail("198.51.100.7")
	}
	l.succeed("198.51.100.7")

	for i := 0; i < failsBeforeBlock-1; i++ {
		l.fail("198.51.100.7")
		if l.blocked("198.51.100.7") {
			t.Fatal("old failures still counted after a successful handshake")
		}
	}
}

// Failures spread far apart do not accumulate into a block.
func TestLimiterFailuresAgeOut(t *testing.T) {
	l, advance := testLimiter()
	for i := 0; i < failsBeforeBlock*2; i++ {
		l.fail("198.51.100.7")
		advance(failWindow + time.Minute)
		if l.blocked("198.51.100.7") {
			t.Fatalf("blocked by failures spaced more than %s apart", failWindow)
		}
	}
}

func TestLimiterBoundsItsOwnMemory(t *testing.T) {
	l, advance := testLimiter()
	for i := 0; i < maxTrackedAddrs+500; i++ {
		l.fail(strings.Repeat("a", 3) + string(rune('0'+i%10)) + "." + string(rune('a'+i%26)) + strconv.Itoa(i))
		advance(time.Millisecond)
	}
	if got := len(l.addrs); got > maxTrackedAddrs {
		t.Fatalf("limiter tracks %d addresses, cap is %d", got, maxTrackedAddrs)
	}
}

// Buckets are per IP, not per connection: every connection gets a fresh
// source port, so counting the pair would never block anyone.
func TestClientAddrDropsThePort(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"198.51.100.7:54321", "198.51.100.7"},
		{"198.51.100.7:1", "198.51.100.7"},
		{"[2a01:4f8:c014:3544::1]:44444", "2a01:4f8:c014:3544::1"},
		{"no-port-here", "no-port-here"},
	} {
		got := clientAddr(&http.Request{RemoteAddr: c.in}, LocalNetworks())
		if got != c.want {
			t.Errorf("clientAddr(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestClientAddrTakesTheForwardedAddressOnlyFromAProxy(t *testing.T) {
	for _, c := range []struct{ remote, forwarded, want string }{
		{"127.0.0.1:40000", "198.51.100.7", "198.51.100.7"},
		{"172.18.0.5:40000", "10.0.0.9, 198.51.100.7", "198.51.100.7"},
		{"[::1]:40000", "2a01:4f8:c014:3544::1", "2a01:4f8:c014:3544::1"},
		{"127.0.0.1:40000", "not-an-address", "127.0.0.1"},
		{"203.0.113.9:40000", "198.51.100.7", "203.0.113.9"},
	} {
		r := &http.Request{RemoteAddr: c.remote, Header: http.Header{"X-Forwarded-For": {c.forwarded}}}
		if got := clientAddr(r, LocalNetworks()); got != c.want {
			t.Errorf("clientAddr(%s, X-Forwarded-For %q) = %q, want %q", c.remote, c.forwarded, got, c.want)
		}
	}
}

// TestAPeerOffTheListNamesNoCaller: a machine on the same network that is not
// a listed proxy cannot pick a fresh bucket for each attempt.
func TestAPeerOffTheListNamesNoCaller(t *testing.T) {
	proxy := []netip.Prefix{netip.MustParsePrefix("192.168.1.2/32")}
	for _, c := range []struct {
		remote  string
		trusted []netip.Prefix
		want    string
	}{
		{"192.168.1.20:40000", proxy, "192.168.1.20"},
		{"127.0.0.1:40000", nil, "127.0.0.1"},
		{"192.168.1.2:40000", proxy, "198.51.100.7"},
	} {
		r := &http.Request{RemoteAddr: c.remote, Header: http.Header{"X-Forwarded-For": {"198.51.100.7"}}}
		if got := clientAddr(r, c.trusted); got != c.want {
			t.Errorf("clientAddr(%s, trusted %v) = %q, want %q", c.remote, c.trusted, got, c.want)
		}
	}
}

// TestBehindAProxyOneCallerCannotLockOutTheOthers: every caller of a relay
// behind a reverse proxy arrives from the proxy's address.
func TestBehindAProxyOneCallerCannotLockOutTheOthers(t *testing.T) {
	relay := New()
	relay.TrustedProxies = LocalNetworks
	srv := httptest.NewServer(relay)
	t.Cleanup(srv.Close)
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/relay/connect"
	dial := func(from string) (*websocket.Conn, *http.Response, error) {
		ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
		defer cancel()
		return websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: http.Header{"X-Forwarded-For": {from}}})
	}

	for i := 0; i < failsBeforeBlock; i++ {
		c, _, err := dial("203.0.113.66")
		if err != nil {
			t.Fatalf("stranger's dial %d: %v", i, err)
		}
		readFrame(t, c, TypeChallenge)
		writeFrame(t, c, TypeHello, Hello{Key: "too-short", Announce: Announce{InstanceID: bravoID}})
		ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
		_, _, _ = c.Read(ctx)
		cancel()
		_ = c.CloseNow()
	}
	if _, resp, err := dial("203.0.113.66"); err == nil || resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatal("the stranger was not blocked, so this test proves nothing")
	}

	c, _, err := dial("198.51.100.7")
	if err != nil {
		t.Fatalf("a member behind the same proxy was refused: %v", err)
	}
	_ = c.CloseNow()
}

// An address that fails once and never comes back, the usual scanner, is
// forgotten once its failure has aged out. The privacy policy promises this.
func TestLimiterForgetsAnAddressThatNeverReturns(t *testing.T) {
	l, advance := testLimiter()
	l.fail("198.51.100.7")
	advance(failWindow + time.Second)
	l.sweep()
	if n := l.tracked(); n != 0 {
		t.Fatalf("%d records left after the failure aged out, want 0", n)
	}
}

func TestLimiterKeepsABlockedAddressUntilTheBlockEnds(t *testing.T) {
	l, advance := testLimiter()
	for i := 0; i < failsBeforeBlock+16; i++ {
		l.fail("198.51.100.7")
	}
	advance(failWindow + time.Minute)
	l.sweep()
	if !l.blocked("198.51.100.7") {
		t.Fatal("the sweep lifted a block that had not run out")
	}
}

// policyRetention is how long the relay's privacy policy says a failed
// address is kept, so changing the limiter's constants without the policy
// fails here.
const policyRetention = 61 * time.Minute

// Whatever the history, a record has run out policyRetention minus sweepEvery
// after the last failure, so the next sweep deletes it within the published
// figure.
func TestLimiterRetentionIsBoundedAfterTheLastFailure(t *testing.T) {
	for _, fails := range []int{1, failsBeforeBlock - 1, failsBeforeBlock, failsBeforeBlock + 3, failsBeforeBlock + 40} {
		l, advance := testLimiter()
		for i := 0; i < fails; i++ {
			l.fail("198.51.100.7")
		}
		advance(policyRetention - sweepEvery + time.Second)
		l.sweep()
		if n := l.tracked(); n != 0 {
			t.Fatalf("after %d failures, %d records left %s past the last failure, want 0", fails, n, policyRetention-sweepEvery)
		}
	}
}

// A single caller never fails while blocked, because ServeHTTP answers 429
// before the handshake, so fail only runs once a block is over. The backoff
// still has to grow on that path, and the sweep, run on every step here, must
// not wipe the record in between.
func TestLimiterBackoffGrowsForACallerThatWaitsOutEachBlock(t *testing.T) {
	for _, every := range []time.Duration{time.Second, 37 * time.Second} {
		l, advance := testLimiter()
		var longest time.Duration
		for elapsed := time.Duration(0); elapsed < 6*time.Hour; elapsed += every {
			l.sweep()
			if !l.blocked("198.51.100.7") {
				l.fail("198.51.100.7")
			}
			a := l.addrs["198.51.100.7"]
			if a == nil || a.blockFor < longest {
				t.Fatalf("a caller retrying every %s had its backoff reset at %s, after reaching %s", every, elapsed, longest)
			}
			longest = a.blockFor
			advance(every)
		}
		if longest != maxBlock {
			t.Fatalf("a caller retrying every %s reached a longest block of %s, want %s", every, longest, maxBlock)
		}
	}
}

// The request path sweeps on its own, at most once a minute, so a relay that
// only ever sees traffic still forgets without a separate timer.
func TestLimiterSweepsOnTheRequestPath(t *testing.T) {
	l, advance := testLimiter()
	l.fail("198.51.100.7")
	advance(policyRetention)
	l.blocked("203.0.113.9")
	if n := l.tracked(); n != 0 {
		t.Fatalf("%d records left after a request came in past the retention bound, want 0", n)
	}
}

// A client that hangs up before its hello, as one does that stops following a
// relay while it dials, has tried no key and holds nothing open.
func TestAClientThatHangsUpBeforeItsHelloIsNotBlocked(t *testing.T) {
	relay := New()
	srv := httptest.NewServer(relay)
	t.Cleanup(srv.Close)
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/relay/connect"
	dial := func() (*websocket.Conn, *http.Response, error) {
		ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
		defer cancel()
		return websocket.Dial(ctx, url, nil)
	}

	for i := range 2 * failsBeforeBlock {
		c, _, err := dial()
		if err != nil {
			t.Fatalf("dial %d: %v", i, err)
		}
		readFrame(t, c, TypeChallenge)
		_ = c.CloseNow()
	}
	// The relay notices each hang-up a moment after it happened.
	time.Sleep(time.Second)
	c, resp, err := dial()
	if err != nil {
		t.Fatalf("a client that hung up before its hello is refused: %v %v", err, resp)
	}
	_ = c.CloseNow()
}

func TestAClientThatSendsAnOversizedFirstFrameStillCountsAsFailing(t *testing.T) {
	srv := httptest.NewServer(New())
	t.Cleanup(srv.Close)
	url := "ws" + strings.TrimPrefix(srv.URL, "http") + "/relay/connect"
	frame, _ := Encode(TypeHello, Hello{Key: strings.Repeat("k", 5<<10), Announce: Announce{InstanceID: alphaID}})
	for i := range failsBeforeBlock {
		ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
		c, _, err := websocket.Dial(ctx, url, nil)
		if err != nil {
			cancel()
			t.Fatalf("dial %d: %v", i, err)
		}
		readFrame(t, c, TypeChallenge)
		_ = c.Write(ctx, websocket.MessageText, frame)
		_, _, _ = c.Read(ctx)
		cancel()
		_ = c.CloseNow()
	}
	time.Sleep(time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), wsTimeout)
	defer cancel()
	if _, resp, err := websocket.Dial(ctx, url, nil); err == nil || resp == nil || resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("after %d oversized first frames the dial got %v, want 429", failsBeforeBlock, err)
	}
}
