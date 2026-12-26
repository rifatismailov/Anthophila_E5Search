package result

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDecimalAlwaysHasFraction(t *testing.T) {
	for v, want := range map[Decimal]string{0: "0.0000", 1: "1.0000", -1: "-1.0000", 0.87654: "0.8765", 1e-9: "0.0000"} {
		if b, err := json.Marshal(v); err != nil || string(b) != want {
			t.Errorf("%v: %s %v", float64(v), b, err)
		}
	}
	if _, err := json.Marshal(Decimal(math.NaN())); err == nil {
		t.Error("NaN is not JSON")
	}
}

func TestEventNumbersAndDecoderPrematch(t *testing.T) {
	p := filepath.Join(t.TempDir(), "r.json")
	r := rec("job")
	r.VerdictScore, r.Matches = 1, []Match{{PositionID: "1", Similarity: 1, ZScore: 3}}
	if err := NewStore(p).Append(r); err != nil {
		t.Fatal(err)
	}
	rejected := Record{JobID: "bad", Status: StatusRejected, Verdict: VerdictError}
	if err := NewStore(p).Append(rejected); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	ls := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(ls) != 2 || !strings.Contains(ls[1], `"verdict_score":0.0000`) {
		t.Fatalf("%s", b)
	}
	for _, want := range []string{`"verdict_score":1.0000`, `"similarity":1.0000`, `"z_score":3.0000`} {
		if !strings.Contains(ls[0], want) {
			t.Errorf("no %s in %s", want, ls[0])
		}
	}
	for _, l := range ls { // deploy/manager/0004-e5search_decoder.xml looks for exactly this
		if !strings.Contains(l, `"integration":"anthophila_e5search"`) {
			t.Errorf("the Wazuh decoder would not match: %s", l)
		}
	}
}
