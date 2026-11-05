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

// Analysis is the outcome for one document. Score is the highest calibrated
// z-score over all catalog positions (0 when the engine is not calibrated).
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
