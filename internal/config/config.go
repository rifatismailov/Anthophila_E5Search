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
	// DocScanDir is the folder of the DocScan queue: empty is the default one,
	// "off" turns this intake off.
	DocScanDir string `json:"docscan_dir,omitempty"`
	// MaxQueued limits the documents waiting in the queue before the DocScan
	// intake pauses; 0 is the default (10000).
	MaxQueued int `json:"max_queued,omitempty"`
}

// ResultsPath is the file the Wazuh agent reads.
func (c Config) ResultsPath() string {
	return filepath.Join(c.DataDir, "results", "E5Search-results.json")
}

// DocScanQueueDir returns the folder to take the DocScan queue from, or "".
func (c Config) DocScanQueueDir() string {
	switch c.DocScanDir {
	case "off":
		return ""
	case "":
		if base := os.Getenv("ProgramData"); base != "" {
			return filepath.Join(base, "DocScan", "critical")
		}
		return ""
	}
	return c.DocScanDir
}

func (c Config) validate() error {
	if c.Threshold < -1 || c.Threshold > 1 {
		return errors.New("threshold must be in cosine-similarity range [-1,1]")
	}
	if c.MaxQueued < 0 {
		return errors.New("max_queued must not be negative")
	}
	if c.DocScanDir != "" && c.DocScanDir != "off" && !filepath.IsAbs(c.DocScanDir) {
		return errors.New("docscan_dir must be an absolute path or \"off\"")
	}
	return nil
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
	if err := c.validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func Save(path string, c Config) error {
	if c.DataDir == "" || c.Pipe == "" || c.ModelDir == "" || c.Catalog == "" {
		return errors.New("all configuration paths and pipe are required")
	}
	if err := c.validate(); err != nil {
		return err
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
