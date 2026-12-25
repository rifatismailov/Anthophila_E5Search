package intake

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/rifatismailov/Anthophila_E5Search/internal/queue"
)

var safeName = regexp.MustCompile(`^[A-Za-z0-9_-]{1,120}(\.[0-9]{1,4})?\.bin$`)

// RejectStore keeps refused input encrypted with the protector of the queue.
type RejectStore struct {
	dir       string
	protector queue.Protector
}

func NewRejectStore(dir string, p queue.Protector) *RejectStore {
	return &RejectStore{dir: dir, protector: p}
}

func (s *RejectStore) Save(name string, data []byte) error {
	if !safeName.MatchString(name) {
		return errors.New("invalid rejected file name")
	}
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	sealed, err := s.protector.Protect(data)
	if err != nil {
		return fmt.Errorf("encrypt: %w", err)
	}
	f, err := os.CreateTemp(s.dir, ".rejected-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	_, err = f.Write(sealed)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(s.dir, name))
}
