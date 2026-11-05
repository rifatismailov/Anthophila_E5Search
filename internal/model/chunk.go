package model

import (
	"strings"
	"unicode"
)

// Chunk is a contiguous part of the document. Lo and Hi are rune offsets
// (Hi exclusive) into the original text, used as the locator.
type Chunk struct {
	Text   string
	Lo, Hi int
}

// ChunkText splits text into overlapping windows of at most limit tokens that
// start every stride tokens, so the whole text is covered. tokens must return
// the token count of one whitespace-delimited word (without special tokens).
func ChunkText(text string, tokens func(string) int, limit, stride int) []Chunk {
	if limit <= 0 || stride <= 0 || stride > limit {
		return nil
	}
	runes := []rune(text)
	type word struct{ lo, hi, n int }
	var words []word
	for i := 0; i < len(runes); {
		for i < len(runes) && unicode.IsSpace(runes[i]) {
			i++
		}
		lo := i
		for i < len(runes) && !unicode.IsSpace(runes[i]) {
			i++
		}
		if i > lo {
			n := tokens(string(runes[lo:i]))
			if n < 1 {
				n = 1
			}
			words = append(words, word{lo, i, n})
		}
	}
	var out []Chunk
	for start := 0; start < len(words); {
		sum, end := 0, start
		for end < len(words) && (sum+words[end].n <= limit || end == start) {
			sum += words[end].n
			end++
		}
		out = append(out, Chunk{Text: string(runes[words[start].lo:words[end-1].hi]), Lo: words[start].lo, Hi: words[end-1].hi})
		if end == len(words) {
			break
		}
		// advance by about stride tokens, always by at least one word
		adv, next := 0, start
		for next < end-1 && adv+words[next].n <= stride {
			adv += words[next].n
			next++
		}
		if next == start {
			next++
		}
		start = next
	}
	return out
}

// ChunkChars splits text into overlapping character windows exactly like the
// pilot evaluator (crit/tests/evaluate_semantic_retrieval.py): a window ends at
// the last newline or space in its second half when it does not reach the end
// of the text, and the next window starts overlap characters earlier. Offsets
// are rune offsets.
func ChunkChars(text string, size, overlap int) []Chunk {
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
	var out []Chunk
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
			out = append(out, Chunk{Text: string(r[start:end]), Lo: start, Hi: end})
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
