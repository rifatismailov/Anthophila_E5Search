package document

import (
	"strings"
	"testing"
)

const goodSHA = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func goodV2() Job {
	return Job{
		Document:  Info{Name: "n.docx", Format: "docx", SizeBytes: 10, SHA256: goodSHA},
		TextInfo:  &TextInfo{TotalChars: 7, FragmentCount: 2},
		Fragments: []Fragment{{Index: 0, Start: 0, End: 3, Text: "абв"}, {Index: 1, Start: 2, End: 7, Text: "вгдеж"}},
	}
}

func TestPrepareAllowsContiguousFragmentsWithoutOverlap(t *testing.T) {
	j := Job{Document: Info{Format: "txt", SHA256: goodSHA},
		TextInfo:  &TextInfo{TotalChars: 7, FragmentCount: 2},
		Fragments: []Fragment{{Index: 0, Start: 0, End: 3, Text: "абв"}, {Index: 1, Start: 3, End: 7, Text: "гдеж"}}}
	if err := j.Prepare(); err != nil {
		t.Fatalf("contiguous fragments must be accepted: %v", err)
	}
}

func TestPrepareV2Valid(t *testing.T) {
	j := goodV2()
	if err := j.Prepare(); err != nil {
		t.Fatalf("valid job rejected: %v", err)
	}
}

func TestPrepareV2Rejects(t *testing.T) {
	cases := map[string]func(*Job){
		"bad sha":           func(j *Job) { j.Document.SHA256 = "bad" },
		"no format":         func(j *Job) { j.Document.Format = " " },
		"negative size":     func(j *Job) { j.Document.SizeBytes = -1 },
		"no fragments":      func(j *Job) { j.Fragments = nil; j.TextInfo = nil },
		"wrong index":       func(j *Job) { j.Fragments[1].Index = 5 },
		"empty fragment":    func(j *Job) { j.Fragments[0].Text = "  " },
		"length mismatch":   func(j *Job) { j.Fragments[0].End = 99 },
		"start not growing": func(j *Job) { j.Fragments[1].Start = 0; j.Fragments[1].End = 5 },
		"count mismatch":    func(j *Job) { j.TextInfo.FragmentCount = 9 },
		"total too small":   func(j *Job) { j.TextInfo.TotalChars = 3 },
		"end after a gap":   func(j *Job) { j.Fragments[1].Start = 5; j.Fragments[1].End = 10 },
		"negative start":    func(j *Job) { j.Fragments[0].Start = -1; j.Fragments[0].End = 2 },
		"blank legacy text": func(j *Job) { j.Fragments = nil; j.TextInfo = nil; j.Text = " \n " },
	}
	for name, mutate := range cases {
		j := goodV2()
		mutate(&j)
		if err := j.Prepare(); err == nil {
			t.Errorf("%s: invalid job accepted", name)
		}
	}
}

// The splitting algorithm leaves out windows of whitespace only.
func TestPrepareAcceptsSkippedBlankWindows(t *testing.T) {
	words := strings.Repeat("слово ", 200)
	for name, text := range map[string]string{
		"blank head":            strings.Repeat("\n", 800) + words,
		"blank middle":          words + strings.Repeat("\n", 1500) + words,
		"blank head and middle": strings.Repeat("\n", 800) + words + strings.Repeat("\n", 1500) + words,
		"blank tail":            words + strings.Repeat("\n", 1500),
	} {
		j := Job{Document: Info{Format: "txt", SHA256: goodSHA}, Fragments: SplitChars(text, 700, 120)}
		end, gap := 0, j.Fragments[0].Start > 0
		for _, f := range j.Fragments {
			gap = gap || f.Start > end
			end = f.End
		}
		total := len([]rune(text))
		if !gap && end == total {
			t.Fatalf("%s: the text has no skipped window, the test checks nothing", name)
		}
		j.TextInfo = &TextInfo{TotalChars: total, FragmentCount: len(j.Fragments)}
		if err := j.Prepare(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPrepareLegacyV1(t *testing.T) {
	j := Job{DocumentType: "Наказ", Text: strings.Repeat("слово ", 400), DocumentSHA256: "sha256:" + strings.ToUpper(goodSHA),
		Metadata: map[string]any{"file_name": "a.md"}}
	if err := j.Prepare(); err != nil {
		t.Fatal(err)
	}
	if j.Document.Format != "Наказ" || j.Document.Name != "a.md" || j.Document.SHA256 != goodSHA {
		t.Fatalf("legacy fields not converted: %+v", j.Document)
	}
	if len(j.Fragments) < 3 || j.Text != "" || j.DocumentType != "" {
		t.Fatalf("legacy job not canonicalised: %d fragments, text=%q", len(j.Fragments), j.Text)
	}
	if j.Fragments[len(j.Fragments)-1].End != j.TextInfo.TotalChars-1 && j.Fragments[len(j.Fragments)-1].End != j.TextInfo.TotalChars {
		t.Fatalf("fragments do not reach the end of the text")
	}
}

func TestSplitCharsOffsetsMatchText(t *testing.T) {
	text := strings.Repeat("Слово слово\nінше слово ", 200)
	r := []rune(text)
	fr := SplitChars(text, 700, 120)
	if len(fr) < 4 || fr[0].Start != 0 {
		t.Fatalf("unexpected split: %d", len(fr))
	}
	for i, f := range fr {
		if string(r[f.Start:f.End]) != f.Text || f.Index != i {
			t.Fatalf("fragment %d does not match its offsets", i)
		}
		if i > 0 && f.Start > fr[i-1].End {
			t.Fatalf("gap before fragment %d", i)
		}
	}
	if fr[len(fr)-1].End != len(r) {
		t.Fatal("last fragment must reach the end")
	}
}
