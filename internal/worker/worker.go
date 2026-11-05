package worker

import (
	"context"
	"log"
	"time"

	"github.com/rifatismailov/Anthophila_E5Search/internal/analyzer"
	"github.com/rifatismailov/Anthophila_E5Search/internal/queue"
	"github.com/rifatismailov/Anthophila_E5Search/internal/result"
)

type Processor struct {
	Queue        *queue.Store
	Analyzer     analyzer.Engine
	Results      *result.Store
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
	analysis, analyzeErr := p.Analyzer.Analyze(ctx, job)
	if analyzeErr != nil {
		if releaseErr := p.Queue.Release(id); releaseErr != nil {
			return true, releaseErr
		}
		return true, analyzeErr
	}
	if analysis.Matches == nil {
		analysis.Matches = []result.Match{} // the output schema promises a list, never null
	}
	status := "no_matches"
	if len(analysis.Matches) != 0 {
		status = "matches_found"
	}
	record := result.Record{
		JobID:          id,
		DocumentSHA256: job.DocumentSHA256,
		Document:       metadataString(job.Metadata, "file_name"),
		DocumentType:   job.DocumentType,
		Metadata:       job.Metadata,
		CheckedAt:      time.Now().UTC(),
		Status:         status,
		Verdict:        analysis.Verdict,
		VerdictScore:   analysis.Score,
		Matches:        analysis.Matches,
	}
	if record.Document == "" {
		record.Document = "(name not supplied)"
	}
	if err := p.Results.Append(record); err != nil {
		if releaseErr := p.Queue.Release(id); releaseErr != nil {
			return true, releaseErr
		}
		return true, err
	}
	return true, p.Queue.Complete(id)
}

func metadataString(metadata map[string]any, key string) string {
	if metadata == nil {
		return ""
	}
	value, _ := metadata[key].(string)
	return value
}
