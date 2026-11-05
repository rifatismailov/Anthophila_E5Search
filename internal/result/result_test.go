package result

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
)

func rec(id string) Record {
	return Record{JobID: id, Status: "no_matches", Verdict: "no_match",
		Document: document.Info{Name: "а.docx", Format: "docx", SHA256: "abc", SizeBytes: 5}}
}

func lines(t *testing.T, p string) []string {
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

func TestAppendWritesOneCompactLinePerDocumentAndDeduplicates(t *testing.T) {
	p := filepath.Join(t.TempDir(), "results", "E5Search-results.json")
	s := NewStore(p)
	for _, id := range []string{"job-1", "job-1", "job-2"} {
		if err := s.Append(rec(id)); err != nil {
			t.Fatal(err)
		}
	}
	ls := lines(t, p)
	if len(ls) != 2 {
		t.Fatalf("expected 2 lines, got %d", len(ls))
	}
	for _, l := range ls {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("line is not a JSON object: %v", err)
		}
		if m["integration"] != "anthophila_e5search" || m["matches"] == nil {
			t.Fatalf("missing fields: %v", m)
		}
	}
	// a restarted service must not rewrite a job that is already in the file
	if err := NewStore(p).Append(rec("job-2")); err != nil {
		t.Fatal(err)
	}
	if len(lines(t, p)) != 2 {
		t.Fatal("duplicate written after restart")
	}
}

func TestAppendRepairsUnterminatedLastLine(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.json")
	if err := os.WriteFile(p, []byte(`{"job_id":"old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewStore(p).Append(rec("new")); err != nil {
		t.Fatal(err)
	}
	if ls := lines(t, p); len(ls) != 2 || !strings.Contains(ls[1], `"new"`) {
		t.Fatalf("crash-truncated line not repaired: %v", ls)
	}
}

func TestOversizeEventDropsMetadata(t *testing.T) {
	r := rec("big")
	r.Metadata = map[string]any{"x": strings.Repeat("я", MaxLineBytes)}
	p := filepath.Join(t.TempDir(), "r.json")
	if err := NewStore(p).Append(r); err != nil {
		t.Fatal(err)
	}
	l := lines(t, p)[0]
	if len(l) > MaxLineBytes || !strings.Contains(l, `"truncated":true`) {
		t.Fatalf("event not shortened: %d bytes", len(l))
	}
}
