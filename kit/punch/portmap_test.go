package punch

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// fakeGateway answers NAT-PMP or PCP mapping requests on the loopback,
// mapping every internal port to external.
func fakeGateway(t *testing.T, pcp bool, external netip.AddrPort) netip.AddrPort {
	t.Helper()
	c := udp(t)
	go func() {
		buf := make([]byte, 1100)
		for {
			n, from, err := c.ReadFrom(buf)
			if err != nil {
				return
			}
			b := buf[:n]
			switch {
			case pcp && n >= 60 && b[0] == 2 && b[1] == 1:
				resp := make([]byte, 60)
				resp[0], resp[1] = 2, 0x81
				copy(resp[4:8], b[4:8])
				copy(resp[24:36], b[24:36])
				resp[36] = b[36]
				copy(resp[40:42], b[40:42])
				binary.BigEndian.PutUint16(resp[42:], external.Port())
				ip := external.Addr().As16()
				copy(resp[44:], ip[:])
				_, _ = c.WriteTo(resp, from)
			case !pcp && n == 2 && b[0] == 0 && b[1] == 0:
				resp := make([]byte, 12)
				resp[1] = 128
				ip := external.Addr().As4()
				copy(resp[8:], ip[:])
				_, _ = c.WriteTo(resp, from)
			case !pcp && n == 12 && b[0] == 0 && b[1] == 1:
				resp := make([]byte, 16)
				resp[1] = 129
				copy(resp[8:10], b[4:6])
				binary.BigEndian.PutUint16(resp[10:], external.Port())
				copy(resp[12:16], b[8:12])
				_, _ = c.WriteTo(resp, from)
			}
		}
	}()
	return netip.MustParseAddrPort(c.LocalAddr().String())
}

func TestPCPMapsThePort(t *testing.T) {
	want := netip.MustParseAddrPort("198.51.100.4:40001")
	gw := fakeGateway(t, true, want)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, life, err := mapPCP(ctx, gw, 5000, time.Hour)
	if err != nil || got != want || life <= 0 {
		t.Fatalf("PCP mapped %s for %s, %v; want %s", got, life, err, want)
	}
}

func TestNATPMPMapsThePort(t *testing.T) {
	want := netip.MustParseAddrPort("198.51.100.4:40002")
	gw := fakeGateway(t, false, want)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got, life, err := mapNATPMP(ctx, gw, 5000, time.Hour)
	if err != nil || got != want || life <= 0 {
		t.Fatalf("NAT-PMP mapped %s for %s, %v; want %s", got, life, err, want)
	}
}

func TestAGatewayThatDoesNotAnswerIsGivenUpOn(t *testing.T) {
	silent := udp(t)
	gw := netip.MustParseAddrPort(silent.LocalAddr().String())
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, _, err := mapPCP(ctx, gw, 5000, time.Hour); err == nil {
		t.Error("PCP mapped through a silent gateway")
	}
	if _, _, err := mapNATPMP(ctx, gw, 5000, time.Hour); err == nil {
		t.Error("NAT-PMP mapped through a silent gateway")
	}
}

func TestTheGatewaysGuessedAreTheFirstHostOfEachPrivateNetwork(t *testing.T) {
	nets := []*net.IPNet{
		{IP: net.ParseIP("192.168.10.16").To4(), Mask: net.CIDRMask(24, 32)},
		{IP: net.ParseIP("10.1.2.3").To4(), Mask: net.CIDRMask(16, 32)},
		{IP: net.ParseIP("203.0.113.9").To4(), Mask: net.CIDRMask(24, 32)},
	}
	got := firstHosts(nets)
	want := []netip.Addr{netip.MustParseAddr("192.168.10.1"), netip.MustParseAddr("10.1.0.1")}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("gateways %v, want %v", got, want)
	}
}

func TestAMappingWithoutALifetimeIsRenewedOnceAMinute(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		p := &Port{ctx: ctx, cancel: cancel}
		asked := 0
		try := func(_ context.Context, _ netip.AddrPort, _ uint16, life time.Duration) (netip.AddrPort, time.Duration, error) {
			if life > 0 {
				asked++
			}
			if asked > 100 {
				cancel()
			}
			return netip.AddrPort{}, 0, nil
		}
		p.wg.Go(func() { p.renew(netip.AddrPort{}, 5000, 0, try) })
		time.Sleep(10*time.Minute + time.Second)
		cancel()
		p.wg.Wait()
		if asked != 10 {
			t.Fatalf("the gateway was asked %d times in ten minutes, want 10", asked)
		}
	})
}
