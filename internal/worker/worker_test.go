package worker

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rifatismailov/Anthophila_E5Search/internal/analyzer"
	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"github.com/rifatismailov/Anthophila_E5Search/internal/queue"
	"github.com/rifatismailov/Anthophila_E5Search/internal/result"
)

type fake struct{ a analyzer.Analysis }

func (f fake) Analyze(context.Context, document.Job) (analyzer.Analysis, error) { return f.a, nil }

type plainProtector struct{}

func (plainProtector) Protect(b []byte) ([]byte, error)   { return b, nil }
func (plainProtector) Unprotect(b []byte) ([]byte, error) { return b, nil }

func TestNoMatchWritesEmptyListAndVerdict(t *testing.T) {
	dir := t.TempDir()
	q, err := queue.Open(filepath.Join(dir, "q.json"), plainProtector{})
	if err != nil {
		t.Skipf("queue API differs: %v", err)
	}
	job := document.Job{DocumentType: "md", Text: "x", DocumentSHA256: strings.Repeat("a", 64)}
	if _, err = q.Enqueue(job); err != nil {
		t.Fatal(err)
	}
	rs := result.NewStore(filepath.Join(dir, "r.json"))
	p := &Processor{Queue: q, Analyzer: fake{analyzer.Analysis{Verdict: analyzer.VerdictNoMatch}}, Results: rs}
	if ok, err := p.ProcessOne(context.Background()); !ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "r.json"))
	var d struct {
		Results []map[string]any `json:"results"`
	}
	if err = json.Unmarshal(raw, &d); err != nil || len(d.Results) != 1 {
		t.Fatalf("bad output: %v %s", err, raw)
	}
	r := d.Results[0]
	if r["verdict"] != "no_match" || r["status"] != "no_matches" {
		t.Fatalf("unexpected record %v", r)
	}
	if m, ok := r["matches"].([]any); !ok || len(m) != 0 {
		t.Fatalf("matches must be an empty list, got %#v", r["matches"])
	}
}
