package result

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestAppendDeduplicatesJobAndWritesJSON(t *testing.T) {
	p := filepath.Join(t.TempDir(), "results.json")
	s := NewStore(p)
	r := Record{JobID: "job-1", DocumentSHA256: "abc", DocumentType: "Наказ", Status: "no_matches", Matches: []Match{}}
	if err := s.Append(r); err != nil {
		t.Fatal(err)
	}
	if err := s.Append(r); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var got fileData
	if err = json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Results) != 1 {
		t.Fatalf("got %d records", len(got.Results))
	}
}
