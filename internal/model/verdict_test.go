package model

import (
	"path/filepath"
	"testing"

	"github.com/rifatismailov/Anthophila_E5Search/internal/analyzer"
	"github.com/rifatismailov/Anthophila_E5Search/internal/result"
)

func cleanSet(n int, base float64) []map[string]float64 {
	var out []map[string]float64
	for i := 0; i < n; i++ {
		d := float64(i%3) * 0.01 // small spread
		out = append(out, map[string]float64{"1.1": base + d, "1.2": base + d, "2.1": base + d})
	}
	return out
}

func TestCalibrationAndVerdict(t *testing.T) {
	cal, err := BuildCalibration("titles", cleanSet(12, 0.80), 2.0)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cal.json")
	if err = cal.Save(path); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadCalibration(path)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{cal: loaded}
	mk := func(id, title string, sim float64) result.Match {
		return result.Match{PositionID: id, SectionTitle: title, Similarity: result.Decimal(sim)}
	}
	// near the clean baseline -> no match, no matches listed
	got := e.verdict([]result.Match{mk("1.1", "A", 0.805), mk("2.1", "B", 0.80)})
	if got.Verdict != analyzer.VerdictNoMatch || len(got.Matches) != 0 {
		t.Fatalf("expected no_match, got %+v", got)
	}
	// far above baseline -> critical, one match per section title
	got = e.verdict([]result.Match{mk("1.1", "A", 0.90), mk("1.2", "A", 0.90), mk("2.1", "B", 0.80)})
	if got.Verdict != analyzer.VerdictCritical || len(got.Matches) != 1 || got.Score < 2 {
		t.Fatalf("expected one critical match, got %+v", got)
	}
}

func TestCalibrationRejectsTooFewCleanDocs(t *testing.T) {
	if _, err := BuildCalibration("titles", cleanSet(3, 0.8), 2); err == nil {
		t.Fatal("must reject tiny clean sets")
	}
}
