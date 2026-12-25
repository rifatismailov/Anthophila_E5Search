package worker

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rifatismailov/Anthophila_E5Search/internal/analyzer"
	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"github.com/rifatismailov/Anthophila_E5Search/internal/evidence"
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
		t.Fatal(err)
	}
	job := document.Job{DocumentType: "md", Text: "x", DocumentSHA256: strings.Repeat("a", 64)}
	if _, err = q.Enqueue(job); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "results", "E5Search-results.json")
	p := &Processor{Queue: q, Analyzer: fake{analyzer.Analysis{Verdict: analyzer.VerdictNoMatch}}, Results: result.NewStore(out)}
	if ok, err := p.ProcessOne(context.Background()); !ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	raw, _ := os.ReadFile(out)
	var r map[string]any
	if err = json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &r); err != nil {
		t.Fatalf("bad output: %v %s", err, raw)
	}
	if r["verdict"] != "no_match" || r["status"] != "no_matches" {
		t.Fatalf("unexpected record %v", r)
	}
	if m, ok := r["matches"].([]any); !ok || len(m) != 0 {
		t.Fatalf("matches must be an empty list, got %#v", r["matches"])
	}
	if _, has := r["evidence_ref"]; has {
		t.Fatal("no evidence is expected without matches")
	}
}

type encProtector struct{}

func (encProtector) Protect(b []byte) ([]byte, error)   { return append([]byte("ENC:"), b...), nil }
func (encProtector) Unprotect(b []byte) ([]byte, error) { return b[4:], nil }

func TestCriticalDocumentWritesEvidenceAndEventWithoutText(t *testing.T) {
	dir := t.TempDir()
	q, _ := queue.Open(filepath.Join(dir, "q.json"), plainProtector{})
	secret := "дуже секретний фрагмент тексту"
	job := document.Job{
		Document:  document.Info{Name: "a.docx", Format: "docx", SizeBytes: 9, SHA256: strings.Repeat("b", 64)},
		Fragments: []document.Fragment{{Index: 0, Start: 0, End: 5, Text: "інше!"}, {Index: 1, Start: 4, End: 4 + 30, Text: secret}},
	}
	if _, err := q.Enqueue(job); err != nil {
		t.Fatal(err)
	}
	eng := fake{analyzer.Analysis{Verdict: analyzer.VerdictCritical, Score: 0.9,
		Matches: []result.Match{{PositionID: "6.1", SectionTitle: "Розвідка", Similarity: 0.9, FragmentIndex: 1, Locator: "char:4-34"}}}}
	ev := evidence.NewStore(filepath.Join(dir, "evidence"), encProtector{})
	out := filepath.Join(dir, "results", "E5Search-results.json")
	p := &Processor{Queue: q, Analyzer: eng, Results: result.NewStore(out), Evidence: ev}
	if ok, err := p.ProcessOne(context.Background()); !ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	raw, _ := os.ReadFile(out)
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), "інше") {
		t.Fatal("document text leaked into the Wazuh event")
	}
	var r struct {
		EvidenceRef string `json:"evidence_ref"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(raw))), &r); err != nil || r.EvidenceRef == "" {
		t.Fatalf("event must reference the evidence: %v %s", err, raw)
	}
	it, err := ev.Load(r.EvidenceRef)
	if err != nil || len(it.Fragments) != 1 || it.Fragments[0].Text != secret {
		t.Fatalf("evidence must hold exactly the matched fragment: %+v %v", it, err)
	}
}

type broken struct{}

func (broken) Analyze(context.Context, document.Job) (analyzer.Analysis, error) {
	return analyzer.Analysis{}, errors.New("model failure")
}

func TestFailedAnalysisIsReportedOnceAndRetried(t *testing.T) {
	dir := t.TempDir()
	q, _ := queue.Open(filepath.Join(dir, "q.json"), plainProtector{})
	if _, err := q.Enqueue(document.Job{DocumentType: "md", Text: "x", DocumentSHA256: strings.Repeat("a", 64)}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "r.json")
	p := &Processor{Queue: q, Analyzer: broken{}, Results: result.NewStore(out)}
	for i := 0; i < 2; i++ {
		if _, err := p.ProcessOne(context.Background()); err == nil {
			t.Fatal("failure not returned")
		}
	}
	p.Analyzer = fake{analyzer.Analysis{Verdict: analyzer.VerdictNoMatch}}
	if ok, err := p.ProcessOne(context.Background()); !ok || err != nil {
		t.Fatal(ok, err)
	}
	raw, _ := os.ReadFile(out)
	ls := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(ls) != 2 || !strings.Contains(ls[0], `"error_code":"analysis_failed"`) || !strings.Contains(ls[1], `"verdict":"no_match"`) {
		t.Fatalf("%s", raw)
	}
}
