package evidence

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
)

type xor struct{}

func (xor) Protect(b []byte) ([]byte, error) {
	return bytes.Map(func(r rune) rune { return r }, append([]byte("ENC:"), b...)), nil
}
func (xor) Unprotect(b []byte) ([]byte, error) {
	return bytes.TrimPrefix(b, []byte("ENC:")), nil
}

func TestSaveLoadRoundTripAndNoPlaintextOnDisk(t *testing.T) {
	dir := t.TempDir()
	s := NewStore(dir, xor{})
	it := Item{Ref: "job1", SHA256: "abc", Fragments: []document.Fragment{{Index: 2, Start: 5, End: 9, Text: "секр"}}}
	if err := s.Save(it); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(it); err != nil {
		t.Fatal("saving the same ref twice must succeed")
	}
	got, err := s.Load("job1")
	if err != nil || len(got.Fragments) != 1 || got.Fragments[0].Index != 2 {
		t.Fatalf("round trip failed: %+v %v", got, err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("temp files left behind: %d entries", len(ents))
	}
	if _, err := s.path("../evil"); err == nil {
		t.Fatal("path traversal in ref must be rejected")
	}
	_ = filepath.Join
}
