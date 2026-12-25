package result

import (
	"regexp"
	"time"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
)

var (
	ruleName   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	sourceName = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)
)

// maxRules keeps the event below the log line limit.
const maxRules = 100

// FromJob fills the part of an event that describes the document. Metadata is
// free-form and may repeat the text (a title, a subject), so only the known
// fields whose values have a fixed form go into the event.
func FromJob(id string, job document.Job) Record {
	rec := Record{JobID: id, Document: job.Document, Intake: "pipe"}
	if v, _ := job.Metadata["intake"].(string); sourceName.MatchString(v) {
		rec.Intake = v
	}
	rec.Metadata = map[string]any{}
	for _, k := range []string{"created_at", "modified_at", "received_at"} {
		if v, _ := job.Metadata[k].(string); v != "" {
			if _, err := time.Parse(time.RFC3339, v); err == nil {
				rec.Metadata[k] = v
			}
		}
	}
	if v, _ := job.Metadata["source"].(string); sourceName.MatchString(v) {
		rec.Metadata["source"] = v
	}
	var rules []string
	if list, ok := job.Metadata["yara_matches"].([]any); ok {
		for _, item := range list {
			if v, _ := item.(string); ruleName.MatchString(v) && len(rules) < maxRules {
				rules = append(rules, v)
			}
		}
	}
	if len(rules) != 0 || job.Document.Path != "" {
		rec.DocScan = &DocScan{Rules: rules, Path: job.Document.Path}
	}
	return rec
}
