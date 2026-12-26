// Package model runs multilingual-e5-small fully in-process (pure Go, no cgo,
// no Python, no network) using github.com/rostamlabs/rembed.
package model

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/rostamlabs/rembed"

	"github.com/rifatismailov/Anthophila_E5Search/internal/analyzer"
	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"github.com/rifatismailov/Anthophila_E5Search/internal/result"
)

const (
	passagePrefix = "passage: " // document chunks
	queryPrefix   = "query: "   // catalog titles (E5 asymmetric retrieval)
	maxMatches    = 10
	// A fragment above this many characters is split before embedding.
	maxFragmentRunes = 1500
	charChunk        = 700 // ModeCategories window, as in the pilot evaluation
	charOverlap      = 120
)

// Catalog modes. ModeCategories reproduces the pilot A/B evaluation:
// "query: <search_category>. <search_description>" per position, documents cut
// into 700/120 character windows. ModeTitles compares only section titles.
const (
	ModeCategories = "categories"
	ModeTitles     = "titles"
)

type position struct {
	ID, Title, Category string
	Vec                 []float32
}

type Engine struct {
	emb       *rembed.Embedder
	mode      string
	positions []position
	threshold float64
	cal       *Calibration
	mu        sync.Mutex
}

// Start loads the model from a local directory and caches catalog vectors.
func Start(ctx context.Context, modelDir, catalog, calibration, mode string, threshold float64) (*Engine, error) {
	if mode == "" {
		mode = ModeCategories
	}
	if mode != ModeCategories && mode != ModeTitles {
		return nil, fmt.Errorf("unknown catalog mode %q", mode)
	}
	if math.IsNaN(threshold) || threshold < -1 || threshold > 1 {
		return nil, errors.New("threshold must be in cosine-similarity range [-1,1]")
	}
	var cal *Calibration
	if calibration != "" {
		c, err := LoadCalibration(calibration)
		if err != nil {
			return nil, err
		}
		if c.Mode != "" && c.Mode != mode {
			return nil, fmt.Errorf("calibration was built for mode %q but the engine runs in %q", c.Mode, mode)
		}
		cal = c
	}
	raw, err := os.ReadFile(catalog)
	if err != nil {
		return nil, fmt.Errorf("read catalog: %w", err)
	}
	var cat struct {
		Categories []struct {
			PositionID        any    `json:"position_id"`
			SectionTitle      string `json:"section_title"`
			SearchCategory    string `json:"search_category"`
			SearchDescription string `json:"search_description"`
		} `json:"categories"`
	}
	if err = json.Unmarshal(raw, &cat); err != nil {
		return nil, fmt.Errorf("parse catalog: %w", err)
	}
	seen := map[[2]string]bool{}
	var ps []position
	var texts []string
	for _, c := range cat.Categories {
		id := fmt.Sprint(c.PositionID)
		if id == "" || c.SectionTitle == "" {
			continue
		}
		text := c.SectionTitle
		key := [2]string{id, c.SectionTitle}
		if mode == ModeCategories {
			if c.SearchCategory == "" {
				continue
			}
			text = c.SearchCategory + ". " + c.SearchDescription
			key = [2]string{id, ""}
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		ps = append(ps, position{ID: id, Title: c.SectionTitle, Category: c.SearchCategory})
		texts = append(texts, queryPrefix+text)
	}
	if len(ps) == 0 {
		return nil, errors.New("catalog has no usable positions")
	}
	// Local directory only: the explicit path never triggers a Hub download.
	if st, err := os.Stat(modelDir); err != nil || !st.IsDir() {
		return nil, fmt.Errorf("model directory unavailable: %q", modelDir)
	}
	emb, err := rembed.Load(modelDir)
	if err != nil {
		return nil, fmt.Errorf("load local model: %w", err)
	}
	vecs, err := emb.Embed(ctx, texts)
	if err != nil {
		emb.Close()
		return nil, fmt.Errorf("embed catalog: %w", err)
	}
	for i := range ps {
		ps[i].Vec = vecs[i]
	}
	return &Engine{emb: emb, mode: mode, positions: ps, threshold: threshold, cal: cal}, nil
}

func dot(a, b []float32) float64 {
	var s float64
	for i := range a {
		s += float64(a[i]) * float64(b[i])
	}
	return s
}

// Analyze embeds each chunk of the whole document and returns, per position,
// the best-scoring chunk at or above the threshold. Similarity is cosine
// similarity, not a probability.
func (e *Engine) Analyze(ctx context.Context, j document.Job) (analyzer.Analysis, error) {
	all, err := e.ScoreFragments(ctx, j.Fragments)
	if err != nil {
		return analyzer.Analysis{}, err
	}
	if e.cal == nil {
		// Default: the verdict is the raw cosine-similarity threshold.
		out := analyzer.Analysis{Verdict: analyzer.VerdictNoMatch}
		if len(all) > 0 {
			out.Score = float64(all[0].Similarity)
		}
		for _, m := range all {
			if float64(m.Similarity) < e.threshold {
				break // all is sorted by similarity
			}
			out.Verdict = analyzer.VerdictCritical
			out.Matches = append(out.Matches, m)
			if len(out.Matches) == maxMatches {
				break
			}
		}
		return out, nil
	}
	return e.verdict(all), nil
}

// verdict applies the calibrated z-score rule. One match is kept per section
// title because positions of one section share the same title vector.
func (e *Engine) verdict(all []result.Match) analyzer.Analysis {
	var scored []result.Match
	for _, m := range all {
		if z, ok := e.cal.Z(m.PositionID, float64(m.Similarity)); ok {
			m.ZScore = result.Decimal(z)
			scored = append(scored, m)
		}
	}
	sort.SliceStable(scored, func(a, b int) bool { return scored[a].ZScore > scored[b].ZScore })
	a := analyzer.Analysis{Verdict: analyzer.VerdictNoMatch}
	if len(scored) == 0 {
		return a
	}
	a.Score = float64(scored[0].ZScore)
	if a.Score < e.cal.ZThreshold {
		return a
	}
	a.Verdict = analyzer.VerdictCritical
	seen := map[string]bool{}
	for _, m := range scored {
		if float64(m.ZScore) < e.cal.ZThreshold || seen[m.SectionTitle] {
			continue
		}
		seen[m.SectionTitle] = true
		a.Matches = append(a.Matches, m)
		if len(a.Matches) == 5 {
			break
		}
	}
	return a
}

// Scores returns the best-chunk cosine similarity for every catalog position,
// sorted from highest to lowest, without applying the threshold. It exists for
// calibration and evaluation.
func (e *Engine) Scores(ctx context.Context, text string) ([]result.Match, error) {
	return e.ScoreFragments(ctx, document.SplitChars(text, charChunk, charOverlap))
}

// ScoreFragments scores every fragment against the whole catalog and keeps,
// per position, the best fragment. A fragment longer than maxFragmentRunes is
// cut into smaller windows first, because the model reads at most 512 tokens
// and would silently ignore the rest. Locators are offsets in the full text.
func (e *Engine) ScoreFragments(ctx context.Context, fragments []document.Fragment) ([]result.Match, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	type piece struct {
		index, lo, hi int
		text          string
	}
	var pieces []piece
	for _, f := range fragments {
		if utf8.RuneCountInString(f.Text) <= maxFragmentRunes {
			pieces = append(pieces, piece{f.Index, f.Start, f.End, f.Text})
			continue
		}
		for _, sub := range document.SplitChars(f.Text, charChunk, charOverlap) {
			pieces = append(pieces, piece{f.Index, f.Start + sub.Start, f.Start + sub.End, sub.Text})
		}
	}
	best := map[string]result.Match{}
	for _, c := range pieces {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		v, err := e.emb.Embed(ctx, []string{passagePrefix + c.text})
		if err != nil {
			return nil, fmt.Errorf("semantic analysis: %w", err)
		}
		for _, p := range e.positions {
			s := result.Decimal(dot(p.Vec, v[0]))
			if cur, ok := best[p.ID]; !ok || s > cur.Similarity {
				best[p.ID] = result.Match{PositionID: p.ID, SectionTitle: p.Title, Category: p.Category, Similarity: s,
					FragmentIndex: c.index, Locator: fmt.Sprintf("char:%d-%d", c.lo, c.hi)}
			}
		}
	}
	out := make([]result.Match, 0, len(best))
	for _, m := range best {
		out = append(out, m)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Similarity != out[b].Similarity {
			return out[a].Similarity > out[b].Similarity
		}
		return strings.Compare(out[a].PositionID, out[b].PositionID) < 0
	})
	return out, nil
}

func (e *Engine) Close() error {
	if e == nil || e.emb == nil {
		return nil
	}
	return e.emb.Close()
}
