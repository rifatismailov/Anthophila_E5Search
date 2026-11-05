package queue

import (
	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"os"
	"path/filepath"
	"testing"
)

type testProtector struct{}

func (testProtector) Protect(b []byte) ([]byte, error)   { return append([]byte(nil), b...), nil }
func (testProtector) Unprotect(b []byte) ([]byte, error) { return append([]byte(nil), b...), nil }
func TestRecoveryAndSerialClaim(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "queue.json"), testProtector{})
	if err != nil {
		t.Fatal(err)
	}
	j := document.Job{DocumentType: "Наказ", Text: "secret body", DocumentSHA256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
	id, err := s.Enqueue(j)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, ok, err := s.ClaimNext(); err != nil || !ok {
		t.Fatalf("claim: ok=%v err=%v", ok, err)
	}
	if err := s.RecoverProcessing(); err != nil {
		t.Fatal(err)
	}
	got, job, ok, err := s.ClaimNext()
	if err != nil || !ok || got != id || len(job.Fragments) != 1 || job.Fragments[0].Text != "secret body" {
		t.Fatalf("recovered claim: %q %v %v", got, ok, err)
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(s.path), "queue.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) == "" {
		t.Fatal("queue file empty")
	}
}
