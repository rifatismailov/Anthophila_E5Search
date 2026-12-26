package worker

import (
	"context"
	"log"
	"time"

	"github.com/rifatismailov/Anthophila_E5Search/internal/analyzer"
	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"github.com/rifatismailov/Anthophila_E5Search/internal/evidence"
	"github.com/rifatismailov/Anthophila_E5Search/internal/queue"
	"github.com/rifatismailov/Anthophila_E5Search/internal/result"
)

type Processor struct {
	Queue        *queue.Store
	Analyzer     analyzer.Engine
	Results      *result.Store
	Evidence     *evidence.Store // optional; nil disables evidence files
	PollInterval time.Duration
}

// Run processes at most one document at a time. A single call to Run should
// be used for the service's model worker.
func (p *Processor) Run(ctx context.Context) error {
	interval := p.PollInterval
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		processed, err := p.ProcessOne(ctx)
		if err != nil {
			log.Printf("E5Search worker error: %v", err)
		}
		if processed && err == nil {
			continue
		}
		if processed && err != nil {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(interval):
			}
			continue
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func (p *Processor) ProcessOne(ctx context.Context) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	id, job, found, err := p.Queue.ClaimNext()
	if err != nil || !found {
		return false, err
	}
	fail := func(err error) (bool, error) {
		if releaseErr := p.Queue.Release(id); releaseErr != nil {
			return true, releaseErr
		}
		return true, err
	}
	// Jobs queued by an older version are converted to the current schema.
	if err := job.Prepare(); err != nil {
		return fail(err)
	}
	analysis, analyzeErr := p.Analyzer.Analyze(ctx, job)
	if analyzeErr != nil {
		if ctx.Err() == nil { // not a service stop
			failed := result.FromJob(id, job)
			failed.CheckedAt, failed.Status, failed.Verdict = time.Now().UTC(), result.StatusError, result.VerdictError
			failed.ErrorCode = "analysis_failed" // one event per job, the retries are silent
			if err := p.Results.Append(failed); err != nil {
				log.Printf("E5Search: error event not written: %v", err)
			}
		}
		return fail(analyzeErr)
	}
	if analysis.Matches == nil {
		analysis.Matches = []result.Match{} // the output schema promises a list, never null
	}
	status := "no_matches"
	if len(analysis.Matches) != 0 {
		status = "matches_found"
	}
	record := result.FromJob(id, job)
	record.CheckedAt, record.Status = time.Now().UTC(), status
	record.Verdict, record.VerdictScore, record.Matches = analysis.Verdict, result.Decimal(analysis.Score), analysis.Matches
	if record.Document.Name == "" {
		record.Document.Name = "(name not supplied)"
	}
	// Evidence first: an event that names an evidence file must never be
	// written before that file exists.
	if p.Evidence != nil && len(analysis.Matches) != 0 {
		if err := p.Evidence.Save(evidence.Item{Ref: id, SHA256: job.Document.SHA256, Document: job.Document.Name,
			Fragments: matchedFragments(job, analysis.Matches)}); err != nil {
			return fail(err)
		}
		record.EvidenceRef = id
	}
	if err := p.Results.Append(record); err != nil {
		return fail(err)
	}
	return true, p.Queue.Complete(id)
}

// matchedFragments returns the distinct fragments that produced a match.
func matchedFragments(job document.Job, matches []result.Match) []document.Fragment {
	want := map[int]bool{}
	for _, m := range matches {
		want[m.FragmentIndex] = true
	}
	var out []document.Fragment
	for _, f := range job.Fragments {
		if want[f.Index] {
			out = append(out, f)
		}
	}
	return out
}
