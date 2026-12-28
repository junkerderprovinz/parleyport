package fortress

import (
	"strings"
	"testing"

	"github.com/junkerderprovinz/parleyport/kit/group"
)

func TestAMembersNamesStayOnOneLine(t *testing.T) {
	url := relayServer(t)
	a := open(t, "alpha", "alpha-1", setup{relay: url})
	b := &node{name: "bravo-1", app: "bravo", store: &memStore{}, pairStore: &memStore{}}
	cfg := config(t, b, setup{relay: url, host: "tower\nforged"})
	cfg.App.Name, cfg.App.Version = "Bravo\r\nforged", "1.0\x1b[2J"
	cfg.Self = group.Self{Name: "bravo-1\nforged", Deployment: "container\nforged"}
	f, err := Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	waitFor(t, "alpha to know bravo's app", func() bool { m, _ := memberOf(a.f, cfg.Identity.ID()); return m.App.ID == "bravo" && m.Device != "" })

	m, _ := memberOf(a.f, cfg.Identity.ID())
	for _, text := range []string{m.App.Name, m.App.Version, m.Host, m.Device, m.Deployment} {
		if text == "" || strings.ContainsAny(text, "\r\n\x1b") {
			t.Errorf("alpha lists bravo with %q", text)
		}
	}
}
