// Package result writes one JSON event per scanned document to a file that the
// Wazuh agent reads (<localfile><log_format>json</log_format>). The file is
// JSON Lines: every document is exactly one compact line, appended at the end.
package result

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
)

// MaxLineBytes keeps an event below the single-line limit of the Wazuh log
// collector (community reports put it near 65279 bytes).
const MaxLineBytes = 60000

type Match struct {
	PositionID    string  `json:"position_id"`
	SectionTitle  string  `json:"section_title"`
	Category      string  `json:"category,omitempty"`
	Similarity    float64 `json:"similarity"`
	ZScore        float64 `json:"z_score,omitempty"`
	FragmentIndex int     `json:"fragment_index"`
	Locator       string  `json:"locator,omitempty"`
}

type Record struct {
	Integration  string         `json:"integration"`
	EventType    string         `json:"event_type"`
	SchemaVer    string         `json:"schema_version"`
	JobID        string         `json:"job_id"`
	CheckedAt    time.Time      `json:"checked_at"`
	Status       string         `json:"status"`
	Verdict      string         `json:"verdict"`
	VerdictScore float64        `json:"verdict_score"`
	Document     document.Info  `json:"document"`
	Metadata     map[string]any `json:"metadata,omitempty"`
	Matches      []Match        `json:"matches"`
	// EvidenceRef names the encrypted evidence file that holds the matched
	// fragments. The fragments themselves are never written to this file.
	EvidenceRef string `json:"evidence_ref,omitempty"`
	Truncated   bool   `json:"truncated,omitempty"`
}

type Store struct {
	path string
	mu   sync.Mutex
	seen map[string]bool
}

func NewStore(path string) *Store { return &Store{path: path} }

// load reads the job IDs already present so a retried job is not written twice
// and repairs a last line left unterminated by a crash.
func (s *Store) load() error {
	s.seen = map[string]bool{}
	f, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var r struct {
			JobID string `json:"job_id"`
		}
		if json.Unmarshal(sc.Bytes(), &r) == nil && r.JobID != "" {
			s.seen[r.JobID] = true
		}
	}
	return sc.Err()
}

func (s *Store) Append(rec Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.Document.SHA256 == "" || rec.Document.Format == "" {
		return errors.New("result must include document.sha256 and document.format")
	}
	if s.seen == nil {
		if err := s.load(); err != nil {
			return err
		}
	}
	if rec.JobID != "" && s.seen[rec.JobID] {
		return nil
	}
	rec.Integration, rec.EventType, rec.SchemaVer = "anthophila_e5search", "document_scan", "2.0"
	if rec.Matches == nil {
		rec.Matches = []Match{}
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	if len(line) > MaxLineBytes {
		rec.Metadata, rec.Truncated = nil, true
		if line, err = json.Marshal(rec); err != nil {
			return err
		}
		if len(line) > MaxLineBytes {
			return fmt.Errorf("event is %d bytes, above the %d byte log line limit", len(line), MaxLineBytes)
		}
	}
	if err = os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(s.path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	// A crash can leave the last line without its newline; finish it first so
	// the next event starts on its own line.
	if st, err := f.Stat(); err == nil && st.Size() > 0 {
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, st.Size()-1); err == nil && last[0] != '\n' {
			line = append([]byte{'\n'}, line...)
		}
	}
	if _, err = f.Write(append(bytes.TrimRight(line, "\n"), '\n')); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if rec.JobID != "" {
		s.seen[rec.JobID] = true
	}
	return nil
}
