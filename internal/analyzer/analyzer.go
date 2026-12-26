package analyzer

import (
	"context"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"github.com/rifatismailov/Anthophila_E5Search/internal/result"
)

// Verdict values returned by an Engine.
const (
	VerdictCritical = "critical_candidate"
	VerdictNoMatch  = "no_match"
)

// Analysis is the outcome for one document. Score is the highest similarity
// over all catalog positions, or the highest z-score with a calibration.
type Analysis struct {
	Verdict string
	Score   float64
	Matches []result.Match
}

// Engine analyses one document. A single Processor owns one Engine so
// document inference remains sequential by default.
type Engine interface {
	Analyze(context.Context, document.Job) (Analysis, error)
}
