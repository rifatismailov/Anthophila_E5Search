package model

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
)

// Runs only when E5_MODEL_DIR and E5_CATALOG point at the local model/catalog.
func TestAnalyzeRealModel(t *testing.T) {
	dir, cat := os.Getenv("E5_MODEL_DIR"), os.Getenv("E5_CATALOG")
	if dir == "" || cat == "" {
		t.Skip("E5_MODEL_DIR/E5_CATALOG not set")
	}
	e, err := Start(context.Background(), dir, filepath.Clean(cat), "", "", -1)
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	// Analyze reads the fragments; the queue and the worker always call Prepare first.
	job := document.Job{DocumentType: "txt", DocumentSHA256: strings.Repeat("a", 64),
		Text: "Відомості про склад та чисельність військових частин Збройних Сил України."}
	if err := job.Prepare(); err != nil {
		t.Fatal(err)
	}
	m, err := e.Analyze(context.Background(), job)
	if err != nil || len(m.Matches) == 0 {
		t.Fatalf("matches=%d err=%v", len(m.Matches), err)
	}
	if m.Verdict != "critical_candidate" {
		t.Fatalf("threshold -1 must flag everything, got %q", m.Verdict)
	}
	mm := m.Matches
	for i := 1; i < len(mm); i++ {
		if mm[i].Similarity > mm[i-1].Similarity {
			t.Fatal("matches must be sorted by similarity")
		}
	}
	if mm[0].Locator == "" || mm[0].Similarity > 1.0001 {
		t.Fatalf("bad match %+v", mm[0])
	}
}
