package safefs

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestJunctionRefused(t *testing.T) {
	dir := t.TempDir()
	real, junction := filepath.Join(dir, "real"), filepath.Join(dir, "critical")
	os.Mkdir(real, 0o700)
	os.WriteFile(filepath.Join(real, "critical.json"), []byte("x"), 0o600)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, real).CombinedOutput(); err != nil {
		t.Skipf("mklink: %v %s", err, out)
	}
	if err := (OS{}).CheckDir(junction); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("CheckDir: %v", err)
	}
	p := filepath.Join(junction, "critical.json")
	if err := (OS{}).Inspect(p); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("Inspect: %v", err)
	}
	if _, err := (OS{}).Open(p); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("Open: %v", err)
	}
	// a junction in place of the file itself
	if err := (OS{}).Inspect(junction); !errors.Is(err, ErrUnsafe) {
		t.Fatalf("Inspect junction: %v", err)
	}
}

// A writer such as DocScan (no FILE_SHARE_DELETE) blocks both steps.
func TestBusyWhileWriterHasTheFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "critical.json")
	os.WriteFile(p, []byte("x"), 0o600)
	name, _ := windows.UTF16PtrFromString(p)
	h, err := windows.CreateFile(name, windows.FILE_APPEND_DATA, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if err := (OS{}).Inspect(p); err != nil {
		t.Fatalf("Inspect must not conflict with the writer: %v", err)
	}
	if err := (OS{}).Rename(p, p+".sending"); !errors.Is(err, ErrBusy) {
		t.Fatalf("Rename: %v", err)
	}
	if _, err := (OS{}).Open(p); !errors.Is(err, ErrBusy) {
		t.Fatalf("Open: %v", err)
	}
}

func TestFolderACL(t *testing.T) {
	for sddl, weak := range map[string]bool{
		"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)":                 false,
		"O:BAD:P(D;OICI;FA;;;BU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)": false,
		"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)": true,
		"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FW;;;BU)": true,
		"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FW;;;WD)": true,
	} {
		dir := filepath.Join(t.TempDir(), "critical")
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(err)
		}
		sa := windows.SecurityAttributes{Length: 24, SecurityDescriptor: sd}
		name, _ := windows.UTF16PtrFromString(dir)
		if err := windows.CreateDirectory(name, &sa); err != nil {
			t.Skipf("needs an elevated session: %v", err)
		}
		if err := (OS{}).CheckDir(dir); errors.Is(err, ErrWeakACL) != weak {
			t.Errorf("%s: %v", sddl, err)
		}
	}
}
