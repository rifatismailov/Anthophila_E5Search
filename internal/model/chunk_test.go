package model

import (
	"strings"
	"testing"
)

func wordTokens(w string) int { return 1 }

func TestChunkTextCoversWholeText(t *testing.T) {
	text := strings.Repeat("слово ", 1000)
	chunks := ChunkText(text, wordTokens, 400, 350)
	if len(chunks) < 3 {
		t.Fatalf("expected several chunks, got %d", len(chunks))
	}
	if chunks[0].Lo != 0 {
		t.Fatalf("first chunk must start at 0, got %d", chunks[0].Lo)
	}
	r := []rune(strings.TrimSpace(text))
	if chunks[len(chunks)-1].Hi != len(r) {
		t.Fatalf("last chunk must reach end: %d vs %d", chunks[len(chunks)-1].Hi, len(r))
	}
	for i := 1; i < len(chunks); i++ {
		if chunks[i].Lo > chunks[i-1].Hi {
			t.Fatalf("gap between chunks %d and %d", i-1, i)
		}
		if chunks[i].Lo <= chunks[i-1].Lo {
			t.Fatalf("no progress at chunk %d", i)
		}
	}
	for _, c := range chunks {
		if string([]rune(text)[c.Lo:c.Hi]) != c.Text {
			t.Fatal("locator does not match text")
		}
	}
}

func TestChunkTextEdgeCases(t *testing.T) {
	if got := ChunkText("   ", wordTokens, 400, 350); len(got) != 0 {
		t.Fatalf("blank text must give no chunks: %v", got)
	}
	if got := ChunkText("один два", wordTokens, 400, 350); len(got) != 1 {
		t.Fatalf("short text must be one chunk: %v", got)
	}
	// a single word larger than the limit still progresses
	if got := ChunkText("a b c", func(string) int { return 999 }, 400, 350); len(got) == 0 {
		t.Fatal("oversized words must still produce chunks")
	}
}
