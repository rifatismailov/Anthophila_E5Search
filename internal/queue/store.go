package queue

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
)

const queueVersion = 1

type item struct {
	ID        string    `json:"id"`
	Status    string    `json:"status"`
	QueuedAt  time.Time `json:"queued_at"`
	Encrypted string    `json:"encrypted_payload"`
}

type diskQueue struct {
	Version int    `json:"version"`
	Items   []item `json:"items"`
}

type Store struct {
	path      string
	protector Protector
	mu        sync.Mutex
}

func Open(path string, protector Protector) (*Store, error) {
	if protector == nil {
		return nil, errors.New("queue protector is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, fmt.Errorf("create queue directory: %w", err)
	}
	s := &Store{path: path, protector: protector}
	if _, err := s.read(); err != nil {
		return nil, err
	}
	return s, nil
}

// ErrFull means the queue is at its limit; the caller keeps the document and
// tries again later.
var ErrFull = errors.New("queue is full")

// maxLimitedBytes stops a limited Add earlier than the document count does. The
// queue is one file that is rewritten on every change, so it must stay small
// enough to hold in memory.
const maxLimitedBytes = 256 << 20

// Enqueue queues a document under a new random id.
func (s *Store) Enqueue(job document.Job) (string, error) {
	id, err := newID()
	if err != nil {
		return "", err
	}
	_, err = s.Add(id, job, 0)
	if err != nil {
		return "", err
	}
	return id, nil
}

// Add queues a document under the given id. When it returns without an error
// the document is on the disk. An id that is already queued is not added again
// (added is false). With limit > 0 a queue of that many documents is ErrFull.
func (s *Store) Add(id string, job document.Job, limit int) (added bool, err error) {
	if id == "" {
		return false, errors.New("queue item id is required")
	}
	if err := job.Prepare(); err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dq, err := s.read()
	if err != nil {
		return false, err
	}
	size := 0
	for _, queued := range dq.Items {
		if queued.ID == id {
			return false, nil
		}
		size += len(queued.Encrypted)
	}
	if limit > 0 && (len(dq.Items) >= limit || size >= maxLimitedBytes) {
		return false, ErrFull
	}
	payload, err := json.Marshal(job)
	if err != nil {
		return false, err
	}
	sealed, err := s.protector.Protect(payload)
	if err != nil {
		return false, fmt.Errorf("encrypt queued document: %w", err)
	}
	dq.Items = append(dq.Items, item{ID: id, Status: "pending", QueuedAt: time.Now().UTC(), Encrypted: base64.StdEncoding.EncodeToString(sealed)})
	return true, s.write(dq)
}

func (s *Store) ClaimNext() (string, document.Job, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dq, err := s.read()
	if err != nil {
		return "", document.Job{}, false, err
	}
	for i := range dq.Items {
		if dq.Items[i].Status != "pending" {
			continue
		}
		sealed, err := base64.StdEncoding.DecodeString(dq.Items[i].Encrypted)
		if err != nil {
			return "", document.Job{}, false, fmt.Errorf("decode encrypted payload for %s: %w", dq.Items[i].ID, err)
		}
		plain, err := s.protector.Unprotect(sealed)
		if err != nil {
			return "", document.Job{}, false, fmt.Errorf("decrypt queued document %s: %w", dq.Items[i].ID, err)
		}
		var job document.Job
		if err := json.Unmarshal(plain, &job); err != nil {
			return "", document.Job{}, false, fmt.Errorf("decode queued document %s: %w", dq.Items[i].ID, err)
		}
		dq.Items[i].Status = "processing"
		if err := s.write(dq); err != nil {
			return "", document.Job{}, false, err
		}
		return dq.Items[i].ID, job, true, nil
	}
	return "", document.Job{}, false, nil
}

func (s *Store) Release(id string) error { return s.settle(id, "pending") }

func (s *Store) Complete(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dq, err := s.read()
	if err != nil {
		return err
	}
	for i := range dq.Items {
		if dq.Items[i].ID == id {
			dq.Items = append(dq.Items[:i], dq.Items[i+1:]...)
			return s.write(dq)
		}
	}
	return fmt.Errorf("queue item %q does not exist", id)
}

func (s *Store) PendingCount() (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dq, err := s.read()
	if err != nil {
		return 0, err
	}
	count := 0
	for _, queued := range dq.Items {
		if queued.Status == "pending" {
			count++
		}
	}
	return count, nil
}

func (s *Store) RecoverProcessing() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dq, err := s.read()
	if err != nil {
		return err
	}
	changed := false
	for i := range dq.Items {
		if dq.Items[i].Status == "processing" {
			dq.Items[i].Status = "pending"
			changed = true
		}
	}
	if changed {
		return s.write(dq)
	}
	return nil
}

func (s *Store) settle(id, status string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dq, err := s.read()
	if err != nil {
		return err
	}
	for i := range dq.Items {
		if dq.Items[i].ID == id {
			dq.Items[i].Status = status
			return s.write(dq)
		}
	}
	return fmt.Errorf("queue item %q does not exist", id)
}

func (s *Store) read() (diskQueue, error) {
	data, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return diskQueue{Version: queueVersion, Items: []item{}}, nil
	}
	if err != nil {
		return diskQueue{}, fmt.Errorf("read queue: %w", err)
	}
	var dq diskQueue
	if err := json.Unmarshal(data, &dq); err != nil {
		return diskQueue{}, fmt.Errorf("parse queue file: %w", err)
	}
	if dq.Version != queueVersion {
		return diskQueue{}, fmt.Errorf("unsupported queue version %d", dq.Version)
	}
	return dq, nil
}

func (s *Store) write(dq diskQueue) error {
	data, err := json.MarshalIndent(dq, "", "  ")
	if err != nil {
		return err
	}
	if err := atomicWrite(s.path, append(data, '\n')); err != nil {
		return fmt.Errorf("write queue: %w", err)
	}
	return nil
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
