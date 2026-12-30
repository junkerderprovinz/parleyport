// Package components names ParleyPort and the programs its kit brings along,
// for an app's components card, with the version the build carries, the
// licence and what each is for, in English and German.
package components

import (
	"runtime/debug"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// Component is one row of the card.
type Component struct {
	Name string `json:"name"`
	// Version is the release the build carries or, for a fork, the release
	// the fork builds on. Build is the module version as the build has it.
	Version string `json:"version"`
	Build   string `json:"build"`
	RepoURL string `json:"repoUrl"`
	// Fork is the repository of the fork the kit builds, where it builds one.
	Fork       string `json:"fork,omitempty"`
	License    string `json:"license"`
	LicenseURL string `json:"licenseUrl"`
	// Hint is the line in the (i) beside the name, by language.
	Hint map[string]string `json:"hint"`
}

var known = []struct {
	module string
	Component
}{
	{"github.com/junkerderprovinz/yggdrasil-go", Component{
		Name:       "Yggdrasil",
		RepoURL:    "https://github.com/yggdrasil-network/yggdrasil-go",
		Fork:       "https://github.com/junkerderprovinz/yggdrasil-go",
		License:    "LGPL-3.0 with a linking exception",
		LicenseURL: "https://github.com/junkerderprovinz/parleyport/blob/main/kit/ygg/LICENSE.yggdrasil-go",
		Hint: map[string]string{
			"en": "Connects a group's devices directly where the network allows, on the project relay and on your own.",
			"de": "Verbindet die Geräte einer Gruppe direkt, wo das Netz es zulässt, am Projekt-Relay und an deinem eigenen.",
		},
	}},
	{"filippo.io/age", Component{
		Name:       "age",
		RepoURL:    "https://github.com/FiloSottile/age",
		License:    "BSD-3-Clause",
		LicenseURL: "https://github.com/FiloSottile/age/blob/main/LICENSE",
		Hint: map[string]string{
			"en": "Seals calls and stored logins for the device they are meant for, with post-quantum keys.",
			"de": "Versiegelt Aufrufe und gespeicherte Zugänge für das Gerät, für das sie bestimmt sind, mit post-quanten-sicheren Schlüsseln.",
		},
	}},
	{"github.com/junkerderprovinz/parleyport", Component{
		Name:       "ParleyPort",
		RepoURL:    "https://github.com/junkerderprovinz/parleyport",
		License:    "AGPL-3.0",
		LicenseURL: "https://github.com/junkerderprovinz/parleyport/blob/main/LICENSE",
		Hint: map[string]string{
			"en": "Pairs your devices and connects them with each other.",
			"de": "Koppelt deine Geräte und verbindet sie miteinander.",
		},
	}},
}

// List is every component the running build carries.
func List() []Component {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return nil
	}
	return listed(info)
}

func listed(info *debug.BuildInfo) []Component {
	// ParleyPort's own helpers carry it as the main module, an app as a
	// dependency.
	mods := append([]*debug.Module{&info.Main}, info.Deps...)
	var out []Component
	for _, k := range known {
		for _, m := range mods {
			if m.Replace != nil {
				m = m.Replace
			}
			if m.Path != k.module {
				continue
			}
			c := k.Component
			c.Build, c.Version = m.Version, released(m.Version)
			out = append(out, c)
		}
	}
	return out
}

// released is the release a module version stands for: the version itself
// for a release, the release before it for a pseudo-version made after one,
// and "" for one made before any or for a build without a version.
func released(v string) string {
	if !module.IsPseudoVersion(v) {
		return semver.Canonical(v)
	}
	base, err := module.PseudoVersionBase(v)
	if err != nil {
		return ""
	}
	return base
}
