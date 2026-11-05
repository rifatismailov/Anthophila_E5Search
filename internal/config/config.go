package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const DefaultPipe = `\\.\pipe\E5Search.Submit`

type Config struct {
	DataDir  string `json:"data_dir"`
	Pipe     string `json:"pipe"`
	ModelDir string `json:"model_dir"`
	Catalog  string `json:"catalog"`
	// CatalogMode is "categories" (default) or "titles".
	CatalogMode string `json:"catalog_mode,omitempty"`
	// Calibration is optional; without it the verdict is "not_calibrated".
	Calibration string  `json:"calibration,omitempty"`
	Threshold   float64 `json:"threshold"`
}

func DefaultPath() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Anthophila_E5Search", "config.json")
}

func Load(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read configuration %q: %w", path, err)
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return Config{}, fmt.Errorf("parse configuration: %w", err)
	}
	if c.DataDir == "" || c.Pipe == "" || c.ModelDir == "" || c.Catalog == "" {
		return Config{}, errors.New("configuration is incomplete; run E5Search.exe configure")
	}
	if c.Threshold < -1 || c.Threshold > 1 {
		return Config{}, errors.New("threshold must be in cosine-similarity range [-1,1]")
	}
	return c, nil
}

func Save(path string, c Config) error {
	if c.DataDir == "" || c.Pipe == "" || c.ModelDir == "" || c.Catalog == "" {
		return errors.New("all configuration paths and pipe are required")
	}
	if c.Threshold < -1 || c.Threshold > 1 {
		return errors.New("threshold must be in cosine-similarity range [-1,1]")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".config-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err = f.Write(append(b, '\n')); err != nil {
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
	return replace(tmp, path)
}
