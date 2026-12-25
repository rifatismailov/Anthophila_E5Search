// Package intake is the one way into the queue. The transports (the named pipe
// and the DocScan queue file) only read and parse; validation, idempotency,
// encryption and the handling of refused input are here.
package intake

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"github.com/rifatismailov/Anthophila_E5Search/internal/queue"
	"github.com/rifatismailov/Anthophila_E5Search/internal/result"
)

// Names of the transports, the "intake" field of the results.
const (
	Pipe         = "pipe"
	DocScanQueue = "docscan-queue"
)

// DefaultMaxQueued is the limit for sources that can wait.
const DefaultMaxQueued = 10000

var (
	// ErrInvalid: the document can never be accepted.
	ErrInvalid = errors.New("invalid document")
	// ErrQueueFull: try the same document again later.
	ErrQueueFull = queue.ErrFull
)

// Source says where a document came from. Key identifies its place in the
// source (file and line): the same place with the same document is one job, so
// it can be offered again after a crash. Without a Key every call is a new job.
type Source struct {
	Intake string
	Key    string
}

type Queue interface {
	Enqueue(document.Job) (string, error)
	Add(id string, job document.Job, limit int) (bool, error)
}

type Results interface {
	Has(jobID string) (bool, error)
	Append(result.Record) error
}

// Rejects stores refused input, encrypted. Saving a name twice is harmless.
type Rejects interface {
	Save(name string, data []byte) error
}

type Service struct {
	Queue     Queue
	Results   Results
	Rejects   Rejects
	MaxQueued int // for sources with a Key; 0 is DefaultMaxQueued
	Now       func() time.Time
	Logf      func(string, ...any)
}

// Accept validates a document and queues it. No error means the document is on
// the disk in the encrypted queue (or was already there, or already has its
// result).
func (s *Service) Accept(job document.Job, src Source) (string, error) {
	if err := document.CheckMetadata(job.Metadata); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if err := job.Prepare(); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	meta := map[string]any{}
	for k, v := range job.Metadata {
		meta[k] = v
	}
	meta["intake"] = src.Intake
	if src.Intake == DocScanQueue {
		meta["source"] = "docscan" // DocScan itself writes "yara"
	}
	job.Metadata = meta
	if src.Key == "" {
		id, err := s.Queue.Enqueue(job)
		if err != nil {
			return "", fmt.Errorf("enqueue document: %w", err)
		}
		s.Logf("accepted document job id=%s intake=%s", id, src.Intake)
		return id, nil
	}
	id := jobID(src, job.Document.SHA256)
	// Processed before a crash, but its source was not removed yet.
	if done, err := s.Results.Has(id); err != nil {
		return "", fmt.Errorf("read results: %w", err)
	} else if done {
		return id, nil
	}
	limit := s.MaxQueued
	if limit <= 0 {
		limit = DefaultMaxQueued
	}
	added, err := s.Queue.Add(id, job, limit)
	if err != nil {
		return "", fmt.Errorf("enqueue document: %w", err)
	}
	if added {
		s.Logf("accepted document job id=%s intake=%s", id, src.Intake)
	}
	return id, nil
}

// Rejection is input that cannot be accepted. Reason must not quote the input.
type Rejection struct {
	Name   string // file name in the rejected folder, unique for the place in the source
	Line   int
	SHA256 string // "" when unknown
	Reason string
	Code   string // short form of Reason for the event
}

// SaveRejected stores a piece of refused input, encrypted.
func (s *Service) SaveRejected(name string, data []byte) error {
	if err := s.Rejects.Save(name, data); err != nil {
		return fmt.Errorf("save rejected input: %w", err)
	}
	return nil
}

// Reject reports refused input whose data SaveRejected has already stored.
func (s *Service) Reject(r Rejection, src Source) error {
	rec := result.Record{JobID: jobID(src, r.SHA256), CheckedAt: s.Now().UTC(), Intake: src.Intake,
		Status: result.StatusRejected, Verdict: result.VerdictError, ErrorCode: r.Code,
		Document: document.Info{SHA256: r.SHA256}}
	if err := s.Results.Append(rec); err != nil {
		return fmt.Errorf("write rejection event: %w", err)
	}
	sha := r.SHA256
	if sha == "" {
		sha = "unknown"
	}
	s.Logf("rejected document: intake=%s line=%d sha256=%s reason=%q file=%s", src.Intake, r.Line, sha, r.Reason, r.Name)
	return nil
}

func jobID(src Source, sha string) string {
	h := sha256.Sum256([]byte(src.Intake + "\x00" + src.Key + "\x00" + sha))
	return hex.EncodeToString(h[:16])
}
