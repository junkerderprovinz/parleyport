package sealedkey

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func sysTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, body := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestTheMainboardNamesTheMachine(t *testing.T) {
	sys := sysTree(t, map[string]string{
		"class/dmi/id/product_uuid": "4C4C4544-0042-3510-8052-B7C04F4E3732",
		"block/nvme0n1/wwid":        "eui.0025385b21404321",
	})
	if got := machineIDs(sys); !slices.Equal(got, []string{"4c4c4544-0042-3510-8052-b7c04f4e3732"}) {
		t.Errorf("ids = %q", got)
	}
}

func TestDisksNameAMachineWhoseMainboardHasNoName(t *testing.T) {
	for _, filler := range []string{
		"00000000-0000-0000-0000-000000000000",
		"FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
		"03000200-0400-0500-0006-000700080009",
		"To be filled by O.E.M.",
		"",
	} {
		sys := sysTree(t, map[string]string{
			"class/dmi/id/product_uuid": filler,
			"block/sda/device/wwid":     "naa.5000c500a1b2c3d4",
			"block/sda/removable":       "0",
			"block/sdb/device/wwid":     "naa.5000c500a1b2c3d4",
			"block/sdc/device/wwid":     "t10.usb stick 1234",
			"block/sdc/removable":       "1",
			"block/nvme0n1/wwid":        "eui.0025385b21404321",
			"block/loop0/removable":     "0",
		})
		if got := machineIDs(sys); !slices.Equal(got, []string{"eui.0025385b21404321", "naa.5000c500a1b2c3d4"}) {
			t.Errorf("%q: ids = %q", filler, got)
		}
	}
	if got := machineIDs(t.TempDir()); len(got) != 0 {
		t.Errorf("a machine without either = %q", got)
	}
}
