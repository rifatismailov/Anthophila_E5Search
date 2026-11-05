package config

import (
	"path/filepath"
	"testing"
)

func TestSaveAndLoad(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	want := Config{DataDir: "data", Pipe: DefaultPipe, ModelDir: "model", Catalog: "catalog.json", Threshold: .75}
	if err := Save(p, want); err != nil {
		t.Fatal(err)
	}
	got, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("loaded config differs: %#v", got)
	}
}
