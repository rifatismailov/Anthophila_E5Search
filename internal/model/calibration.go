package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"time"
)

// minStd keeps the z-score finite for positions with almost constant baselines.
const minStd = 1e-3

type PositionBaseline struct {
	Mean float64 `json:"mean"`
	Std  float64 `json:"std"`
}

// Calibration holds per-position baselines measured on documents known to be
// clean. A document is scored by how far its best chunk similarity lies above
// that baseline (z-score). It is a ranking statistic, not a probability.
type Calibration struct {
	Method     string                      `json:"method"`
	Mode       string                      `json:"mode,omitempty"`
	CreatedAt  time.Time                   `json:"created_at"`
	CleanDocs  int                         `json:"clean_docs"`
	ZThreshold float64                     `json:"z_threshold"`
	Positions  map[string]PositionBaseline `json:"positions"`
}

// BuildCalibration computes baselines from per-document position similarities
// of clean documents.
func BuildCalibration(mode string, clean []map[string]float64, zThreshold float64) (*Calibration, error) {
	if len(clean) < 10 {
		return nil, fmt.Errorf("need at least 10 clean documents, got %d", len(clean))
	}
	c := &Calibration{Method: "clean-baseline-zscore-v1", Mode: mode, CreatedAt: time.Now().UTC(), CleanDocs: len(clean), ZThreshold: zThreshold, Positions: map[string]PositionBaseline{}}
	for id := range clean[0] {
		var sum float64
		for _, d := range clean {
			sum += d[id]
		}
		mean := sum / float64(len(clean))
		var ss float64
		for _, d := range clean {
			ss += (d[id] - mean) * (d[id] - mean)
		}
		c.Positions[id] = PositionBaseline{Mean: mean, Std: math.Max(math.Sqrt(ss/float64(len(clean))), minStd)}
	}
	return c, nil
}

func LoadCalibration(path string) (*Calibration, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read calibration: %w", err)
	}
	var c Calibration
	if err = json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse calibration: %w", err)
	}
	if len(c.Positions) == 0 || c.ZThreshold <= 0 {
		return nil, errors.New("calibration is empty or has no z_threshold")
	}
	return &c, nil
}

func (c *Calibration) Save(path string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// Z returns the z-score of similarity s for a position, and false when the
// position is absent from the calibration.
func (c *Calibration) Z(id string, s float64) (float64, bool) {
	b, ok := c.Positions[id]
	if !ok {
		return 0, false
	}
	return (s - b.Mean) / b.Std, true
}
