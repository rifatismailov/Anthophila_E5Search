// Package evidence keeps the fragments that produced a detection, encrypted
// with the same protector as the queue (Windows DPAPI). The Wazuh event only
// carries a reference; the text stays on the host.
package evidence

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"github.com/rifatismailov/Anthophila_E5Search/internal/queue"
)

var safeRef = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

type Item struct {
	Ref       string              `json:"ref"`
	SHA256    string              `json:"document_sha256"`
	Document  string              `json:"document_name,omitempty"`
	Fragments []document.Fragment `json:"fragments"`
}

type Store struct {
	dir       string
	protector queue.Protector
}

func NewStore(dir string, p queue.Protector) *Store { return &Store{dir: dir, protector: p} }

func (s *Store) path(ref string) (string, error) {
	if !safeRef.MatchString(ref) {
		return "", fmt.Errorf("invalid evidence ref %q", ref)
	}
	return filepath.Join(s.dir, ref+".bin"), nil
}

// Save writes the encrypted fragments atomically. Saving the same ref again
// replaces the file, so a retried job is harmless.
func (s *Store) Save(it Item) error {
	p, err := s.path(it.Ref)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(it)
	if err != nil {
		return err
	}
	enc, err := s.protector.Protect(raw)
	if err != nil {
		return fmt.Errorf("encrypt evidence: %w", err)
	}
	if err = os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, ".evidence-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(enc); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Load decrypts one evidence file. It must run under the account that wrote it.
func (s *Store) Load(ref string) (Item, error) {
	p, err := s.path(ref)
	if err != nil {
		return Item{}, err
	}
	enc, err := os.ReadFile(p)
	if err != nil {
		return Item{}, err
	}
	raw, err := s.protector.Unprotect(enc)
	if err != nil {
		return Item{}, fmt.Errorf("decrypt evidence: %w", err)
	}
	var it Item
	if err = json.Unmarshal(raw, &it); err != nil {
		return Item{}, errors.New("evidence file is corrupt")
	}
	return it, nil
}
