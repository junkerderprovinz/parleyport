package sealedkey

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// maxDisks bounds the work of a start on a machine with a shelf of disks.
const maxDisks = 16

// MachineIDs returns what a Linux machine is known by and a container without
// extra rights can read: the mainboard's UUID, or without a usable one the
// names of the disks built in. The UUID is readable by root alone. Elsewhere it
// returns nothing. The identifiers open the key, so no app logs or exports them.
func MachineIDs() []string { return machineIDs("/sys") }

func machineIDs(sys string) []string {
	if id := readID(filepath.Join(sys, "class/dmi/id/product_uuid")); usable(id) {
		return []string{id}
	}
	var ids []string
	blocks, _ := filepath.Glob(filepath.Join(sys, "block/*"))
	for _, block := range blocks {
		if readID(filepath.Join(block, "removable")) == "1" {
			continue
		}
		for _, name := range []string{"wwid", "device/wwid"} {
			if id := readID(filepath.Join(block, name)); usable(id) {
				ids = append(ids, id)
				break
			}
		}
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	return ids[:min(len(ids), maxDisks)]
}

func readID(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(string(raw)))
}

// fillers are the identifiers board makers ship in place of real ones.
var fillers = []string{
	"03000200-0400-0500-0006-000700080009",
	"12345678-1234-5678-90ab-cddeefaabbcc",
	"not settable",
	"not specified",
	"not present",
	"to be filled by o.e.m.",
	"default string",
}

// usable reports whether id can tell one machine from another.
func usable(id string) bool {
	if len(id) < 8 || slices.Contains(fillers, id) {
		return false
	}
	seen := map[rune]bool{}
	for _, r := range id {
		if r != '-' && r != ' ' && r != '.' {
			seen[r] = true
		}
	}
	return len(seen) > 2
}
