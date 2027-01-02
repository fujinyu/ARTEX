// Package knowledgebase holds the pure functions of the batch-5 RAG
// knowledge base: chunking, the embedder client and configuration. It must
// not import server/; the persistence boundary is db/.
package knowledgebase

import (
	"strings"
)

// MaxChunkRunes mirrors db.MaxKnowledgeChunkRunes (spec §5: content ≤700
// characters). Kept as its own constant so the pure layer stays import-free.
const (
	MaxChunkRunes  = 700
	DefaultOverlap = 100
)

// ChunkText slices text into ≤maxRunes rune windows with a fixed overlap,
// keeping seam context retrievable by the keyword layer. Blank input yields
// no chunks; callers reject empty docs before ingest.
func ChunkText(text string, maxRunes, overlap int) []string {
	if maxRunes <= 0 {
		maxRunes = MaxChunkRunes
	}
	if overlap < 0 {
		overlap = 0
	}
	if overlap >= maxRunes {
		overlap = maxRunes / 2
	}
	r := []rune(strings.TrimSpace(text))
	if len(r) == 0 {
		return nil
	}
	if len(r) <= maxRunes {
		return []string{string(r)}
	}
	step := maxRunes - overlap
	out := make([]string, 0, 1+len(r)/step)
	for i := 0; i < len(r); i += step {
		end := i + maxRunes
		if end > len(r) {
			end = len(r)
		}
		out = append(out, string(r[i:end]))
		if end == len(r) {
			break
		}
	}
	return out
}
