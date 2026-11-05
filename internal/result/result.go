package result

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Match struct {
	PositionID   string  `json:"position_id"`
	SectionTitle string  `json:"section_title"`
	Category     string  `json:"category,omitempty"`
	Similarity   float64 `json:"similarity"`
	ZScore       float64 `json:"z_score,omitempty"`
	MatchedText  string  `json:"matched_text"`
	Locator      string  `json:"locator,omitempty"`
}

type Record struct {
	JobID          string         `json:"job_id,omitempty"`
	DocumentSHA256 string         `json:"document_sha256"`
	Document       string         `json:"document"`
	DocumentType   string         `json:"document_type"`
	Metadata       map[string]any `json:"metadata,omitempty"`
	CheckedAt      time.Time      `json:"checked_at"`
	Status         string         `json:"status"`
	Verdict        string         `json:"verdict,omitempty"`
	VerdictScore   float64        `json:"verdict_score,omitempty"`
	Matches        []Match        `json:"matches"`
}

type fileData struct {
	SchemaVersion string   `json:"schema_version"`
	Results       []Record `json:"results"`
}

type Store struct {
	path string
	mu   sync.Mutex
}

func NewStore(path string) *Store { return &Store{path: path} }

func (s *Store) Append(record Record) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if record.DocumentSHA256 == "" || record.DocumentType == "" {
		return errors.New("result must include document_sha256 and document_type")
	}
	data := fileData{SchemaVersion: "1.0", Results: []Record{}}
	if raw, err := os.ReadFile(s.path); err == nil {
		if err := json.Unmarshal(raw, &data); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if data.SchemaVersion == "" {
		data.SchemaVersion = "1.0"
	}
	if record.JobID != "" {
		for _, existing := range data.Results {
			if existing.JobID == record.JobID {
				return nil
			}
		}
	}
	data.Results = append(data.Results, record)
	encoded, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	return atomicResultWrite(s.path, append(encoded, '\n'))
}
