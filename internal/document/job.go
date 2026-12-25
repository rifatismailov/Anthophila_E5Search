package document

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// MaxRequestBytes bounds the local IPC message, not the document text itself.
const MaxRequestBytes = 128 << 20

// SchemaVersion is the current request schema.
const SchemaVersion = "2.0"

// Default windows used when a legacy request carries one plain text.
const (
	DefaultChunkSize    = 700
	DefaultChunkOverlap = 120
)

type Info struct {
	Name      string `json:"name,omitempty"`
	Format    string `json:"format,omitempty"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
	SHA256    string `json:"sha256,omitempty"`
	Path      string `json:"path,omitempty"`
}

// Fragment is one analysed piece of the document. Start and End are rune
// offsets (End exclusive) into the full extracted text of the document.
type Fragment struct {
	Index int    `json:"index"`
	Start int    `json:"start"`
	End   int    `json:"end"`
	Text  string `json:"text"`
}

type Chunking struct {
	Unit    string `json:"unit,omitempty"`
	Size    int    `json:"size,omitempty"`
	Overlap int    `json:"overlap,omitempty"`
}

type TextInfo struct {
	TotalChars    int       `json:"total_chars"`
	FragmentCount int       `json:"fragment_count"`
	Chunking      *Chunking `json:"chunking,omitempty"`
}

// Job is one document submitted for analysis. The sender splits the text into
// Fragments. The legacy v1 fields (document_type, text, document_sha256) are
// still accepted and converted by Prepare.
type Job struct {
	SchemaVersion string         `json:"schema_version,omitempty"`
	Document      Info           `json:"document"`
	Metadata      map[string]any `json:"metadata,omitempty"`
	TextInfo      *TextInfo      `json:"text_info,omitempty"`
	Fragments     []Fragment     `json:"fragments,omitempty"`

	// Legacy v1 request fields.
	DocumentType   string `json:"document_type,omitempty"`
	Text           string `json:"text,omitempty"`
	DocumentSHA256 string `json:"document_sha256,omitempty"`
}

func normalizeSHA(s string) (string, error) {
	h := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "sha256:")
	decoded, err := hex.DecodeString(h)
	if err != nil || len(decoded) != 32 {
		return "", errors.New("document sha256 must contain a 64-character SHA-256 hex digest")
	}
	return h, nil
}

// Prepare converts a legacy request to the current schema, then validates and
// canonicalises the job. After Prepare the legacy fields are empty and
// Fragments hold the whole text.
func (j *Job) Prepare() error {
	if len(j.Fragments) == 0 && j.Text != "" {
		// legacy v1: one plain text, split with the default windows
		if j.Document.Format == "" {
			j.Document.Format = j.DocumentType
		}
		if j.Document.SHA256 == "" {
			j.Document.SHA256 = j.DocumentSHA256
		}
		if j.Document.Name == "" && j.Metadata != nil {
			j.Document.Name, _ = j.Metadata["file_name"].(string)
		}
		j.Fragments = SplitChars(j.Text, DefaultChunkSize, DefaultChunkOverlap)
		j.TextInfo = &TextInfo{TotalChars: j.Fragments[len(j.Fragments)-1].End, FragmentCount: len(j.Fragments),
			Chunking: &Chunking{Unit: "chars", Size: DefaultChunkSize, Overlap: DefaultChunkOverlap}}
	}
	j.Text, j.DocumentType, j.DocumentSHA256 = "", "", ""
	j.SchemaVersion = SchemaVersion
	return j.validate()
}

func (j *Job) validate() error {
	if strings.TrimSpace(j.Document.Format) == "" {
		return errors.New("document.format is required")
	}
	if j.Document.SizeBytes < 0 {
		return errors.New("document.size_bytes must not be negative")
	}
	sha, err := normalizeSHA(j.Document.SHA256)
	if err != nil {
		return err
	}
	j.Document.SHA256 = sha
	if len(j.Fragments) == 0 {
		return errors.New("full document text is required: fragments must not be empty")
	}
	total, prevStart := 0, -1
	if j.Fragments[0].Start != 0 {
		return fmt.Errorf("fragment 0 must start at 0 (starts at %d): text at the beginning would be skipped", j.Fragments[0].Start)
	}
	for i, f := range j.Fragments {
		if f.Index != i {
			return fmt.Errorf("fragment %d has index %d: indexes must be 0,1,2,... in order", i, f.Index)
		}
		if strings.TrimSpace(f.Text) == "" {
			return fmt.Errorf("fragment %d is empty", i)
		}
		if f.Start < 0 || f.Start <= prevStart {
			return fmt.Errorf("fragment %d: start must be non-negative and increase", i)
		}
		if n := utf8.RuneCountInString(f.Text); f.End-f.Start != n {
			return fmt.Errorf("fragment %d: end-start is %d but the text has %d characters", i, f.End-f.Start, n)
		}
		if f.Start > total {
			return fmt.Errorf("gap in the text: characters %d-%d are in no fragment (fragment %d starts at %d)", total, f.Start, i, f.Start)
		}
		prevStart = f.Start
		if f.End > total {
			total = f.End
		}
		if len(f.Text) > MaxRequestBytes {
			return fmt.Errorf("fragment %d exceeds the request limit of %d bytes", i, MaxRequestBytes)
		}
	}
	if ti := j.TextInfo; ti != nil {
		if ti.FragmentCount != len(j.Fragments) {
			return fmt.Errorf("text_info.fragment_count is %d but %d fragments were sent", ti.FragmentCount, len(j.Fragments))
		}
		if ti.TotalChars != total {
			return fmt.Errorf("text_info.total_chars is %d but the fragments end at %d: the text tail would be skipped or total_chars is wrong", ti.TotalChars, total)
		}
	}
	return nil
}

// SplitChars cuts text into overlapping character windows. A window ends at
// the last newline or space in its second half when it does not reach the end
// of the text, and the next one starts overlap characters earlier. Offsets are
// rune offsets. It is the same algorithm as the pilot evaluator, so senders
// that use it reproduce the measured results.
func SplitChars(text string, size, overlap int) []Fragment {
	if size <= overlap || size <= 0 {
		return nil
	}
	r := []rune(text)
	last := func(from, to int, ch rune) int {
		for i := to - 1; i >= from; i-- {
			if r[i] == ch {
				return i
			}
		}
		return -1
	}
	var out []Fragment
	for start := 0; start < len(r); {
		end := start + size
		if end > len(r) {
			end = len(r)
		}
		if end < len(r) {
			b := last(start+size/2, end, '\n')
			if s := last(start+size/2, end, ' '); s > b {
				b = s
			}
			if b > start {
				end = b
			}
		}
		if strings.TrimSpace(string(r[start:end])) != "" {
			out = append(out, Fragment{Index: len(out), Start: start, End: end, Text: string(r[start:end])})
		}
		if end >= len(r) {
			break
		}
		if next := end - overlap; next > start+1 {
			start = next
		} else {
			start++
		}
	}
	return out
}
