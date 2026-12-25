package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestHardLinkRefusedAndTargetKept(t *testing.T) {
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "critical.json")
	if err := os.WriteFile(target, []byte("system"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target, link); err != nil {
		t.Skip(err)
	}
	if err := (OS{}).Inspect(link); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("Inspect: %v", err)
	}
	if _, err := (OS{}).Open(link); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("Open: %v", err)
	}
	if b, _ := os.ReadFile(target); string(b) != "system" {
		t.Fatal("target changed")
	}
}

func TestRenameNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	os.WriteFile(a, []byte("a"), 0o600)
	os.WriteFile(b, []byte("b"), 0o600)
	if err := (OS{}).Rename(a, b); err == nil {
		t.Fatal("existing target replaced")
	}
	if got, _ := os.ReadFile(b); string(got) != "b" {
		t.Fatal("target changed")
	}
}

func TestOpenDelete(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a")
	os.WriteFile(p, []byte("a"), 0o600)
	f, err := OS{}.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Delete(); err != nil {
		t.Fatal(err)
	}
	f.Close()
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("file still there: %v", err)
	}
}

func TestCheckACL(t *testing.T) {
	const full, read, users = 0x1F01FF, 0x1200A9, "S-1-5-32-545"
	good := []ace{{0, full, sidSystem}, {0, full, sidAdmins}}
	with := func(a ace) []ace { return append(append([]ace{}, good...), a) }
	cases := []struct {
		name  string
		owner string
		aces  []ace
		weak  bool
	}{
		{"docscan folder", sidAdmins, good, false},
		{"users read", sidSystem, with(ace{0, read, users}), true},
		{"everyone generic read", sidSystem, with(ace{0, 0x80000000, "S-1-1-0"}), true},
		{"authenticated users list", sidSystem, with(ace{0, 0x1, "S-1-5-11"}), true},
		{"users read permissions only", sidSystem, with(ace{0, 0x20000, users}), false},
		{"users denied", sidSystem, with(ace{1, full, users}), false},
		{"owned by a user", "S-1-5-21-1-2-3-1001", good, true},
		{"users write", sidSystem, with(ace{0, 0x2, users}), true},
		{"everyone append", sidSystem, with(ace{0, 0x4, "S-1-1-0"}), true},
		{"authenticated users modify", sidSystem, with(ace{0, 0x1301BF, "S-1-5-11"}), true},
		{"generic all", sidSystem, with(ace{0, 0x10000000, users}), true},
		{"change permissions", sidSystem, with(ace{0, 0x40000, users}), true},
		{"unknown type", sidSystem, with(ace{9, 0x2, ""}), true},
	}
	for _, c := range cases {
		if err := checkACL(c.owner, c.aces); errors.Is(err, ErrWeakACL) != c.weak {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
