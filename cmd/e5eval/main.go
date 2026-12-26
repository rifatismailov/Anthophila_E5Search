// Command e5eval scores corpus documents against every catalog position and
// writes the raw similarities as JSON for offline metric computation.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"github.com/rifatismailov/Anthophila_E5Search/internal/model"
)

func main() {
	modelDir := flag.String("model-dir", "", "local multilingual-e5-small directory")
	catalog := flag.String("catalog", "", "PSI search catalog JSON")
	out := flag.String("out", "scores.json", "output JSON (scores, or the calibration file in calibrate mode)")
	mode := flag.String("mode", "scores", "scores | calibrate (files must then be CLEAN documents only)")
	catMode := flag.String("catalog-mode", "categories", "categories | titles")
	z := flag.Float64("z", 2.0, "z-score verdict threshold stored in the calibration")
	flag.Parse()
	files := flag.Args()
	e, err := model.Start(context.Background(), *modelDir, *catalog, "", *catMode, -1)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer e.Close()
	type row struct {
		File   string             `json:"file"`
		Scores map[string]float64 `json:"scores"` // position_id -> similarity
		Best   string             `json:"best_locator"`
	}
	var rows []row
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		text := string(b)
		// drop the YAML front matter (ground-truth labels) and strip, like the pilot evaluator
		if strings.HasPrefix(text, "---") {
			if i := strings.Index(text[3:], "\n---"); i >= 0 {
				rest := text[3+i+4:]
				if j := strings.Index(rest, "\n"); j >= 0 {
					rest = rest[j+1:]
				}
				text = rest
			}
		}
		text = strings.TrimSpace(text)
		frags := document.SplitChars(text, 700, 120)
		all, err := e.ScoreFragments(context.Background(), frags)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		r := row{File: filepath.Base(f), Scores: map[string]float64{}}
		for _, m := range all {
			r.Scores[m.PositionID] = float64(m.Similarity)
		}
		r.Best = all[0].Locator
		rows = append(rows, r)
		fmt.Fprintf(os.Stderr, "%s top=%s %.4f\n", r.File, all[0].PositionID, all[0].Similarity)
	}
	if *mode == "calibrate" {
		var clean []map[string]float64
		for _, r := range rows {
			clean = append(clean, r.Scores)
		}
		cal, err := model.BuildCalibration(*catMode, clean, *z)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err = cal.Save(*out); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	raw, _ := json.Marshal(rows)
	if err := os.WriteFile(*out, raw, 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
