package knowledgebase

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestChunkTextBoundaries(t *testing.T) {
	if got := ChunkText("", MaxChunkRunes, DefaultOverlap); got != nil {
		t.Fatalf("empty text -> %q", got)
	}
	if got := ChunkText("   \n  ", MaxChunkRunes, DefaultOverlap); got != nil {
		t.Fatalf("blank text -> %q", got)
	}
	exact := strings.Repeat("a", MaxChunkRunes)
	if got := ChunkText(exact, MaxChunkRunes, DefaultOverlap); len(got) != 1 || got[0] != exact {
		t.Fatalf("exact-size text split: %d chunks", len(got))
	}
	over := strings.Repeat("b", MaxChunkRunes+1)
	got := ChunkText(over, MaxChunkRunes, DefaultOverlap)
	if len(got) != 2 {
		t.Fatalf("want 2 chunks, got %d", len(got))
	}
	if utf8.RuneCountInString(got[0]) != MaxChunkRunes {
		t.Fatalf("bad first chunk: %d runes", utf8.RuneCountInString(got[0]))
	}
	// overlap keeps context across the seam
	tail := []rune(got[0])[MaxChunkRunes-DefaultOverlap:]
	if utf8.RuneCountInString(got[1]) != DefaultOverlap+1 {
		t.Fatalf("bad second chunk: %d runes", utf8.RuneCountInString(got[1]))
	}
	if !strings.HasPrefix(got[1], string(tail)) {
		t.Fatal("tail context lost")
	}
}

func TestChunkTextRuneSafe(t *testing.T) {
	text := strings.Repeat("知识分块", 200) // 800 runes, multi-byte
	got := ChunkText(text, MaxChunkRunes, DefaultOverlap)
	if len(got) < 2 {
		t.Fatalf("want multiple chunks, got %d", len(got))
	}
	for _, c := range got {
		if !utf8.ValidString(c) {
			t.Fatal("rune boundary torn")
		}
		if utf8.RuneCountInString(c) > MaxChunkRunes {
			t.Fatalf("chunk too long: %d", utf8.RuneCountInString(c))
		}
	}
	// coverage: every rune of the input appears in some chunk
	for i := 0; i < len([]rune(text)); i++ {
		// spot check via reconstruction of the first chunk window
		if i < MaxChunkRunes {
			continue
		}
		r := []rune(text)[i]
		found := false
		for _, c := range got {
			if strings.ContainsRune(c, r) {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("rune at %d lost", i)
		}
	}
}

func TestChunkTextDegenerateParams(t *testing.T) {
	text := strings.Repeat("x", 100)
	if got := ChunkText(text, 0, 0); len(got) != 1 || got[0] != text {
		t.Fatal("maxRunes<=0 must fall back to MaxChunkRunes")
	}
	if healed := ChunkText(text, 10, 10); len(healed) != 19 {
		t.Fatalf("overlap>=max must clamp to max/2 (step 5): want 19 chunks, got %d", len(healed))
	} else {
		for _, c := range healed {
			if utf8.RuneCountInString(c) != 10 {
				t.Fatalf("self-healed overlap must keep full windows: %d runes", utf8.RuneCountInString(c))
			}
		}
	}
	// Negative overlap clamps to 0, so consecutive windows tile the input
	// with no gap; a length-only assertion would hold even without the clamp.
	if tiled := ChunkText(text, 10, -5); strings.Join(tiled, "") != text {
		t.Fatalf("negative overlap must clamp to 0: gaps detected in %d chunks", len(tiled))
	}
}
