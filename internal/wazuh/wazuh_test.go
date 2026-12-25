package wazuh

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const conf = "<ossec_config>\r\n  <client/>\r\n</ossec_config>\r\n<ossec_config>\r\n</ossec_config>\r\n<!-- </ossec_config> -->\r\n"

type fakeAgent struct {
	errs     []error
	restarts int
}

func (a *fakeAgent) Restart() error {
	a.restarts++
	if len(a.errs) == 0 {
		return nil
	}
	err := a.errs[0]
	a.errs = a.errs[1:]
	return err
}

func setup(t *testing.T) (dir, results string) {
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ossec.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, filepath.Join(t.TempDir(), "results", "r.json")
}

func TestAddLocalfile(t *testing.T) {
	const p = `C:\ProgramData\Anthophila_E5Search\results\E5Search-results.json`
	out, changed, err := AddLocalfile(conf, p)
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	if strings.Index(out, p) > strings.Index(out, "<!-- </ossec_config>") || strings.Count(out, "\n") != strings.Count(out, "\r\n") {
		t.Fatalf("%q", out)
	}
	if again, changed, _ := AddLocalfile(out, strings.ToUpper(p)); changed || again != out {
		t.Fatal("added twice")
	}
	if _, changed, _ := AddLocalfile("<!-- <location>"+p+"</location> -->"+conf, p); !changed {
		t.Fatal("a commented location counts as configured")
	}
	if _, _, err := AddLocalfile("", p); err == nil {
		t.Fatal("no </ossec_config> accepted")
	}
}

func TestConfigureOnce(t *testing.T) {
	dir, results := setup(t)
	a := &fakeAgent{}
	for i, want := range []bool{true, false} {
		if changed, err := Configure(dir, results, a); err != nil || changed != want {
			t.Fatalf("run %d: %v %v", i, changed, err)
		}
	}
	if a.restarts != 1 {
		t.Fatalf("%d restarts", a.restarts)
	}
}

func TestConfigureRollsBack(t *testing.T) {
	dir, results := setup(t)
	a := &fakeAgent{errs: []error{errors.New("bad configuration")}}
	if _, err := Configure(dir, results, a); err == nil {
		t.Fatal("failure not reported")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "ossec.conf")); string(b) != conf || a.restarts != 2 {
		t.Fatalf("not restored, %d restarts: %s", a.restarts, b)
	}
}
