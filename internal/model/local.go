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

	"github.com/rostamlabs/rembed"

	"github.com/rifatismailov/Anthophila_E5Search/internal/analyzer"
	"github.com/rifatismailov/Anthophila_E5Search/internal/document"
	"github.com/rifatismailov/Anthophila_E5Search/internal/result"
)

const (
	passagePrefix = "passage: " // document chunks
	queryPrefix   = "query: "   // catalog titles (E5 asymmetric retrieval)
	chunkLimit    = 400         // tokens per chunk, below the 512 model ceiling
	chunkStride   = 350
	maxMatches    = 10
	snippetRunes  = 1200
	charChunk     = 700 // ModeCategories window, as in the pilot evaluation
	charOverlap   = 120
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
	all, err := e.Scores(ctx, j.Text)
	if err != nil {
		return analyzer.Analysis{}, err
	}
	if e.cal == nil {
		// Default: the verdict is the raw cosine-similarity threshold.
		out := analyzer.Analysis{Verdict: analyzer.VerdictNoMatch}
		if len(all) > 0 {
			out.Score = all[0].Similarity
		}
		for _, m := range all {
			if m.Similarity < e.threshold {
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
		if z, ok := e.cal.Z(m.PositionID, m.Similarity); ok {
			m.ZScore = z
			scored = append(scored, m)
		}
	}
	sort.SliceStable(scored, func(a, b int) bool { return scored[a].ZScore > scored[b].ZScore })
	a := analyzer.Analysis{Verdict: analyzer.VerdictNoMatch}
	if len(scored) == 0 {
		return a
	}
	a.Score = scored[0].ZScore
	if a.Score < e.cal.ZThreshold {
		return a
	}
	a.Verdict = analyzer.VerdictCritical
	seen := map[string]bool{}
	for _, m := range scored {
		if m.ZScore < e.cal.ZThreshold || seen[m.SectionTitle] {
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
	e.mu.Lock()
	defer e.mu.Unlock()
	var chunks []Chunk
	if e.mode == ModeCategories {
		chunks = ChunkChars(text, charChunk, charOverlap)
	} else {
		count := func(w string) int { return len(e.emb.Tokenize(w)) - 2 } // minus <s> and </s>
		chunks = ChunkText(text, count, chunkLimit, chunkStride)
	}
	best := map[string]result.Match{}
	for _, c := range chunks {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		v, err := e.emb.Embed(ctx, []string{passagePrefix + c.Text})
		if err != nil {
			return nil, fmt.Errorf("semantic analysis: %w", err)
		}
		snippet := []rune(c.Text)
		if len(snippet) > snippetRunes {
			snippet = snippet[:snippetRunes]
		}
		for _, p := range e.positions {
			s := dot(p.Vec, v[0])
			if cur, ok := best[p.ID]; !ok || s > cur.Similarity {
				best[p.ID] = result.Match{PositionID: p.ID, SectionTitle: p.Title, Category: p.Category, Similarity: s,
					MatchedText: string(snippet), Locator: fmt.Sprintf("char:%d-%d", c.Lo, c.Hi)}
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
