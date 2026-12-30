package components

import (
	"encoding/json"
	"runtime/debug"
	"strings"
	"testing"

	// The build info names only what a binary links, and an app links both
	// through the group.
	_ "github.com/junkerderprovinz/parleyport/kit/group"
)

func TestTheListNamesYggdrasilAndAgeWithTheVersionsTheBuildCarries(t *testing.T) {
	got := map[string]Component{}
	for _, c := range List() {
		got[c.Name] = c
	}
	ygg, age := got["Yggdrasil"], got["age"]
	if ygg.Version != "v0.5.15" || !strings.HasPrefix(ygg.Build, "v0.5.16-0.") || ygg.Fork == "" {
		t.Errorf("Yggdrasil = %+v, want the release its fork builds on", ygg)
	}
	if age.Version != "v1.4.0" || age.Build != "v1.4.0" || age.Fork != "" {
		t.Errorf("age = %+v", age)
	}
	for _, c := range []Component{ygg, age} {
		if c.License == "" || c.LicenseURL == "" || c.RepoURL == "" || c.Hint["en"] == "" || c.Hint["de"] == "" {
			t.Errorf("%s misses a field: %+v", c.Name, c)
		}
	}
}

func TestParleyPortStandsLastInItsOwnList(t *testing.T) {
	list := List()
	if len(list) != 3 {
		t.Fatalf("List() = %+v, want Yggdrasil, age and ParleyPort", list)
	}
	pp := list[2]
	if pp.Name != "ParleyPort" || pp.License == "" || pp.LicenseURL == "" || pp.RepoURL == "" || pp.Hint["en"] == "" || pp.Hint["de"] == "" {
		t.Errorf("the last row = %+v, want ParleyPort with every field", pp)
	}
}

func TestAnAppAndTheFortressHelperBothNameParleyPort(t *testing.T) {
	const path = "github.com/junkerderprovinz/parleyport"
	for name, info := range map[string]*debug.BuildInfo{
		"as a dependency": {Main: debug.Module{Path: "example.org/app", Version: "v3.0.0"}, Deps: []*debug.Module{{Path: path, Version: "v1.6.8"}}},
		"as the program":  {Main: debug.Module{Path: path, Version: "v1.6.8+dirty"}},
	} {
		got := listed(info)
		if len(got) != 1 || got[0].Name != "ParleyPort" || got[0].Version != "v1.6.8" {
			t.Errorf("%s: %+v, want ParleyPort v1.6.8", name, got)
		}
	}
}

func TestAPseudoVersionNamesTheReleaseBeforeIt(t *testing.T) {
	for in, want := range map[string]string{
		"v0.5.16-0.20261204003708-324425816798":    "v0.5.15",
		"v1.4.0":                                   "v1.4.0",
		"v0.0.0-20261204015354-0ac68a5f73bf":       "",
		"v1.2.0-pre.0.20260101000000-abcdefabcdef": "v1.2.0-pre",
		"v1.4.0+dirty":                             "v1.4.0",
		"(devel)":                                  "",
	} {
		if got := released(in); got != want {
			t.Errorf("released(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTheListReadsAsJSON(t *testing.T) {
	b, err := json.Marshal(List())
	if err != nil || !strings.Contains(string(b), `"licenseUrl"`) || !strings.Contains(string(b), `"de"`) {
		t.Fatalf("%s %v", b, err)
	}
}
