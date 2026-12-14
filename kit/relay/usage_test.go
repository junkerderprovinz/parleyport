package relay

import (
	"io"
	"testing"
	"time"
)

func TestAMemberHearsWhatItsGroupsBridgesCarriedToday(t *testing.T) {
	s := New()
	s.BridgeLimits = BridgeLimits{Daily: 10 << 20}
	alpha, bravo := twoMembers(t, bridgeRelayOn(t, s))
	served, calling := bridged(t, alpha, bravo, newToken(t))

	go func() { _, _ = calling.Write(make([]byte, 1<<20)); _ = calling.Close() }()
	_, _ = io.Copy(io.Discard, served)

	for name, c := range map[string]*Client{"alpha": alpha, "bravo": bravo} {
		waitFor(t, name+" hearing the day's use", func() bool {
			use, ok := c.Usage()
			return ok && use.Used == 1<<20 && use.Daily == 10<<20
		})
	}
}

func TestAMemberHearsTheUseWhileABridgeStillCarries(t *testing.T) {
	s := New()
	s.BridgeLimits = BridgeLimits{Daily: 10 << 20}
	s.usageEvery = 0
	alpha, bravo := twoMembers(t, bridgeRelayOn(t, s))
	served, calling := bridged(t, alpha, bravo, newToken(t))

	go func() { _, _ = calling.Write(make([]byte, 1<<20)) }()
	if _, err := io.ReadFull(served, make([]byte, 1<<20)); err != nil {
		t.Fatalf("read: %v", err)
	}
	waitFor(t, "the use of a bridge still open", func() bool {
		use, ok := alpha.Usage()
		return ok && use.Used == 1<<20
	})
}

func TestAMemberJoiningLaterHearsTheDaysUseAtOnce(t *testing.T) {
	s := New()
	s.BridgeLimits = BridgeLimits{Daily: 10 << 20}
	addr := bridgeRelayOn(t, s)
	alpha, bravo := twoMembers(t, addr)
	served, calling := bridged(t, alpha, bravo, newToken(t))
	go func() { _, _ = calling.Write(make([]byte, 1<<20)); _ = calling.Close() }()
	_, _ = io.Copy(io.Discard, served)
	waitFor(t, "the bridge's bytes counted", func() bool {
		use, _ := alpha.Usage()
		return use.Used == 1<<20
	})

	charlie := startClient(t, addr, bridgeKey, charlieID, nil)
	waitFor(t, "the newcomer hearing the day's use", func() bool {
		use, ok := charlie.Usage()
		return ok && use.Used == 1<<20 && use.Daily == 10<<20
	})
}

func TestARelayWithoutADailyLimitTellsWhatItCarried(t *testing.T) {
	addr := bridgeRelayOn(t, New())
	alpha, bravo := twoMembers(t, addr)
	served, calling := bridged(t, alpha, bravo, newToken(t))
	go func() { _, _ = calling.Write(make([]byte, 1<<20)); _ = calling.Close() }()
	_, _ = io.Copy(io.Discard, served)

	charlie := startClient(t, addr, bridgeKey, charlieID, nil)
	for name, c := range map[string]*Client{"alpha": alpha, "charlie": charlie} {
		waitFor(t, name+" hearing the day's use without a limit", func() bool {
			use, ok := c.Usage()
			return ok && use.Used == 1<<20 && use.Daily == 0
		})
	}
}

func TestAClientHasHeardNoUseBeforeTheRelaySaysSo(t *testing.T) {
	if use, ok := (&Client{}).Usage(); ok {
		t.Errorf("Usage() = %+v before the relay said anything", use)
	}
}

func TestYesterdaysUseCountsAsNoneToday(t *testing.T) {
	c := &Client{}
	yesterday := time.Now().UTC().AddDate(0, 0, -1).Format(time.DateOnly)
	c.usage = Usage{Day: yesterday, Used: 5 << 20, Daily: 10 << 20}

	use, ok := c.Usage()
	if !ok || use.Used != 0 || use.Daily != 10<<20 {
		t.Errorf("Usage() = %+v, %v the day after; want nothing used of the same limit", use, ok)
	}
}
