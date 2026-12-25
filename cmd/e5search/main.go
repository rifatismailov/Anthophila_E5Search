package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	appconfig "github.com/rifatismailov/Anthophila_E5Search/internal/config"
	"github.com/rifatismailov/Anthophila_E5Search/internal/daemon"
	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"github.com/rifatismailov/Anthophila_E5Search/internal/ipc"
	"github.com/rifatismailov/Anthophila_E5Search/internal/queue"
	"github.com/rifatismailov/Anthophila_E5Search/internal/servicehost"
	"github.com/rifatismailov/Anthophila_E5Search/internal/wazuh"
)

const defaultPipe = appconfig.DefaultPipe

func main() {
	if err := execute(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "E5Search:", err)
		os.Exit(1)
	}
}

func execute(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: E5Search.exe <configure|service|submit|status> [options]")
	}

	switch args[0] {
	case "configure":
		fs := flag.NewFlagSet("configure", flag.ContinueOnError)
		configPath := fs.String("config", appconfig.DefaultPath(), "configuration file path")
		dataDir := fs.String("data-dir", defaultDataDir(), "directory for queue and results")
		pipeName := fs.String("pipe", defaultPipe, "local Windows named pipe")
		modelDir := fs.String("model-dir", "", "local multilingual-e5-small directory (required)")
		catalog := fs.String("catalog", "", "PSI search catalog JSON (required)")
		threshold := fs.Float64("threshold", 0.875, "minimum cosine similarity for a critical_candidate verdict")
		docscanDir := fs.String("docscan-dir", "", "folder of the DocScan queue (default %ProgramData%\\DocScan\\critical); off turns it off")
		maxQueued := fs.Int("max-queued", 0, "documents in the queue before the DocScan intake pauses (default 10000)")
		ossecDir := fs.String("ossec-dir", wazuh.DefaultDir(), "Wazuh agent directory")
		noWazuh := fs.Bool("no-wazuh", false, "do not add the results file to ossec.conf of the Wazuh agent")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *modelDir == "" || *catalog == "" {
			return errors.New("configure requires --model-dir and --catalog")
		}
		abs := func(p string) (string, error) { return filepath.Abs(p) }
		dataPath, err := abs(*dataDir)
		if err != nil {
			return err
		}
		modelPath, err := abs(*modelDir)
		if err != nil {
			return err
		}
		catalogPath, err := abs(*catalog)
		if err != nil {
			return err
		}
		for _, p := range []string{modelPath, catalogPath} {
			if _, err := os.Stat(p); err != nil {
				return fmt.Errorf("configured file or directory unavailable %q: %w", p, err)
			}
		}
		c := appconfig.Config{DataDir: dataPath, Pipe: *pipeName, ModelDir: modelPath, Catalog: catalogPath, Threshold: *threshold,
			DocScanDir: *docscanDir, MaxQueued: *maxQueued}
		if err := appconfig.Save(*configPath, c); err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "configuration saved: %s\n", *configPath)
		if *noWazuh {
			return nil
		}
		return configureWazuh(*ossecDir, c.ResultsPath())
	case "service":
		fs := flag.NewFlagSet("service", flag.ContinueOnError)
		configPath := fs.String("config", appconfig.DefaultPath(), "configuration file path")
		dataDir := fs.String("data-dir", defaultDataDir(), "directory for queue and results")
		pipeName := fs.String("pipe", defaultPipe, "local Windows named pipe")
		modelDir := fs.String("model-dir", "", "local multilingual-e5-small directory")
		catalog := fs.String("catalog", "", "PSI search catalog JSON")
		calibration := fs.String("calibration", "", "calibration JSON made by e5eval -mode calibrate")
		catalogMode := fs.String("catalog-mode", "", "categories (default) or titles")
		threshold := fs.Float64("threshold", 0.875, "minimum cosine similarity for a critical_candidate verdict")
		docscanDir := fs.String("docscan-dir", "", "folder of the DocScan queue (default %ProgramData%\\DocScan\\critical); off turns it off")
		maxQueued := fs.Int("max-queued", 0, "documents in the queue before the DocScan intake pauses (default 10000)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		c, loadErr := appconfig.Load(*configPath)
		if loadErr != nil {
			if _, statErr := os.Stat(*configPath); statErr == nil {
				return loadErr
			}
			c = appconfig.Config{DataDir: defaultDataDir(), Pipe: defaultPipe, Threshold: 0.875}
		}
		changed := false
		fs.Visit(func(f *flag.Flag) {
			if f.Name != "config" {
				changed = true
			}
		})
		if changed {
			fs.Visit(func(f *flag.Flag) {
				switch f.Name {
				case "data-dir":
					c.DataDir = *dataDir
				case "pipe":
					c.Pipe = *pipeName
				case "model-dir":
					c.ModelDir = *modelDir
				case "catalog":
					c.Catalog = *catalog
				case "catalog-mode":
					c.CatalogMode = *catalogMode
				case "calibration":
					c.Calibration = *calibration
				case "threshold":
					c.Threshold = *threshold
				case "docscan-dir":
					c.DocScanDir = *docscanDir
				case "max-queued":
					c.MaxQueued = *maxQueued
				}
			})
			if c.ModelDir == "" || c.Catalog == "" {
				return errors.New("service configuration requires --model-dir and --catalog")
			}
			var err error
			for _, p := range []*string{&c.DataDir, &c.ModelDir, &c.Catalog} {
				*p, err = filepath.Abs(*p)
				if err != nil {
					return err
				}
			}
			if c.Calibration != "" {
				if c.Calibration, err = filepath.Abs(c.Calibration); err != nil {
					return err
				}
				if _, err := os.Stat(c.Calibration); err != nil {
					return fmt.Errorf("calibration file unavailable %q: %w", c.Calibration, err)
				}
			}
			for _, p := range []string{c.ModelDir, c.Catalog} {
				if _, err := os.Stat(p); err != nil {
					return fmt.Errorf("configured file or directory unavailable %q: %w", p, err)
				}
			}
			if err := appconfig.Save(*configPath, c); err != nil {
				return err
			}
		} else if loadErr != nil {
			return loadErr
		}
		return servicehost.Run("E5Search", func(ctx context.Context) error {
			return daemon.Run(ctx, c)
		})

	case "submit":
		fs := flag.NewFlagSet("submit", flag.ContinueOnError)
		configPath := fs.String("config", appconfig.DefaultPath(), "configuration file path")
		inputFile := fs.String("file", "", "JSON job file to submit; removed after service acceptance")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		c, err := appconfig.Load(*configPath)
		if err != nil {
			return err
		}
		var job document.Job
		input := io.Reader(os.Stdin)
		var source *os.File
		if *inputFile != "" {
			var err error
			source, err = os.Open(*inputFile)
			if err != nil {
				return fmt.Errorf("open job file: %w", err)
			}
			defer source.Close()
			input = source
		}
		dec := json.NewDecoder(io.LimitReader(input, document.MaxRequestBytes+1))
		if err := dec.Decode(&job); err != nil {
			return fmt.Errorf("read job JSON: %w", err)
		}
		if err := job.Prepare(); err != nil {
			return err
		}
		var response ipc.SubmitResponse
		if err := ipc.Submit(c.Pipe, job, &response); err != nil {
			return err
		}
		if err := json.NewEncoder(os.Stdout).Encode(response); err != nil {
			return err
		}
		if *inputFile != "" {
			if err := source.Close(); err != nil {
				return fmt.Errorf("close accepted job file: %w", err)
			}
			if err := os.Remove(*inputFile); err != nil {
				return fmt.Errorf("job accepted with id %s but input file could not be removed: %w", response.ID, err)
			}
		}
		return nil
	case "status":
		fs := flag.NewFlagSet("status", flag.ContinueOnError)
		configPath := fs.String("config", appconfig.DefaultPath(), "configuration file path")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		c, err := appconfig.Load(*configPath)
		if err != nil {
			return err
		}
		p, err := queue.NewOSProtector()
		if err != nil {
			return err
		}
		s, err := queue.Open(filepath.Join(c.DataDir, "queue.json"), p)
		if err != nil {
			return err
		}
		count, err := s.PendingCount()
		if err != nil {
			return err
		}
		pipeErr := ipc.Probe(c.Pipe)
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"intake_available": pipeErr == nil, "pending": count})

	default:
		return fmt.Errorf("unknown command %q; use configure, service, submit, or status", args[0])
	}
}

func configureWazuh(dir, results string) error {
	changed, err := wazuh.Configure(dir, results, wazuh.NewAgent(dir))
	switch {
	case errors.Is(err, os.ErrNotExist):
		fmt.Fprintf(os.Stdout, "Wazuh agent not found in %q: ossec.conf not changed\n", dir)
		return nil
	case err != nil:
		return fmt.Errorf("configuration saved, but the Wazuh agent was not configured: %w", err)
	case changed:
		fmt.Fprintln(os.Stdout, "results file added to ossec.conf, Wazuh agent restarted")
	default:
		fmt.Fprintln(os.Stdout, "ossec.conf already has the results file")
	}
	return nil
}

func defaultDataDir() string {
	if programData := os.Getenv("ProgramData"); programData != "" {
		return filepath.Join(programData, "Anthophila_E5Search")
	}
	if strings.TrimSpace(os.Getenv("HOME")) != "" {
		return filepath.Join(os.Getenv("HOME"), ".local", "share", "Anthophila_E5Search")
	}
	return filepath.Join(os.TempDir(), "Anthophila_E5Search")
}
