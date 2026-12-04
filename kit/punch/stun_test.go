package punch

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func udp(t *testing.T) net.PacketConn {
	t.Helper()
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func TestTheResponderTellsTheAddressItSaw(t *testing.T) {
	server := udp(t)
	go func() { _ = ServeSTUN(server) }()
	client := udp(t)
	got, err := Reflect(client, netip.MustParseAddrPort(server.LocalAddr().String()), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if want := netip.MustParseAddrPort(client.LocalAddr().String()); got != want {
		t.Errorf("reflected %s, want %s", got, want)
	}
}

func TestReflectGivesUpOnASilentServer(t *testing.T) {
	silent := udp(t)
	start := time.Now()
	if _, err := Reflect(udp(t), netip.MustParseAddrPort(silent.LocalAddr().String()), 300*time.Millisecond); err == nil {
		t.Fatal("a silent server reflected an address")
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("gave up after %s", took)
	}
}

func TestTheResponderIgnoresWhatIsNoBindingRequest(t *testing.T) {
	server := udp(t)
	go func() { _ = ServeSTUN(server) }()
	client := udp(t)
	if _, err := client.WriteTo([]byte("hello there, not stun at all"), server.LocalAddr()); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if n, _, err := client.ReadFrom(make([]byte, 1500)); err == nil {
		t.Fatalf("the responder answered %d bytes to junk", n)
	}
}

func TestTheBindingMessagesFollowRFC5389(t *testing.T) {
	var id [12]byte
	copy(id[:], "abcdefghijkl")
	req := bindingRequest(id)
	if len(req) != 20 || req[0] != 0 || req[1] != 1 || req[4] != 0x21 || req[5] != 0x12 || req[6] != 0xa4 || req[7] != 0x42 {
		t.Fatalf("binding request % x", req)
	}
	for _, addr := range []string{"203.0.113.7:4242", "[2001:db8::1]:51820"} {
		ap := netip.MustParseAddrPort(addr)
		got, err := parseResponse(bindingResponse(id, ap), id)
		if err != nil || got != ap {
			t.Errorf("%s came back as %s, %v", addr, got, err)
		}
	}
	var other [12]byte
	if _, err := parseResponse(bindingResponse(id, netip.MustParseAddrPort("203.0.113.7:1")), other); err == nil {
		t.Error("a response to another transaction was taken")
	}
}
