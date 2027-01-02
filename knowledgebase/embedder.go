package knowledgebase

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// EmbedDim is the pinned vector width (column vector(1024), bge-m3 default);
// any other response dimension is a configuration fault, not something to
// paper over (spec §8: no dim key).
const EmbedDim = 1024

// ErrDimMismatch trips the caller's fuse: the endpoint serves a model whose
// vectors are incomparable with the stored column.
var ErrDimMismatch = errors.New("embedding dimension mismatch")

// EmbedError classifies transport/endpoint failures so the queue can pick a
// backoff and the console can echo the error kind without swallowing it.
type EmbedError struct {
	Kind   string // "config" | "transport" | "status" | "decode"
	Status int    // HTTP status for Kind == "status"
	Err    error
}

func (e *EmbedError) Error() string {
	if e.Status != 0 {
		return fmt.Sprintf("embed %s: http %d: %v", e.Kind, e.Status, e.Err)
	}
	return fmt.Sprintf("embed %s: %v", e.Kind, e.Err)
}

func (e *EmbedError) Unwrap() error { return e.Err }

// EmbedTarget is one resolved embedding endpoint. Client is optional; nil
// gets a default with a sane timeout. Proxy-aware clients are built by the
// server side (profile mode reuses the profile's proxy).
type EmbedTarget struct {
	BaseURL string
	APIKey  string
	Model   string
	Client  *http.Client
}

type embeddingsResponse struct {
	Data []struct {
		Index     int       `json:"index"`
		Embedding []float32 `json:"embedding"`
	} `json:"data"`
}

// Embed calls an OpenAI-compatible POST {base}/embeddings (TEI cpu image and
// remote providers both speak it) and returns one vector per input, in input
// order, regardless of the order the endpoint echoes.
func Embed(ctx context.Context, t EmbedTarget, texts []string) ([][]float32, error) {
	if t.BaseURL == "" || t.Model == "" {
		return nil, &EmbedError{Kind: "config", Err: errors.New("embedder needs base_url and model")}
	}
	if len(texts) == 0 {
		return nil, &EmbedError{Kind: "config", Err: errors.New("no text to embed")}
	}
	body, err := json.Marshal(map[string]any{"model": t.Model, "input": texts})
	if err != nil {
		return nil, &EmbedError{Kind: "config", Err: err}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(t.BaseURL, "/")+"/embeddings", bytes.NewReader(body))
	if err != nil {
		return nil, &EmbedError{Kind: "config", Err: err}
	}
	req.Header.Set("Content-Type", "application/json")
	if t.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+t.APIKey)
	}
	client := t.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, &EmbedError{Kind: "transport", Err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, &EmbedError{Kind: "transport", Err: err}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &EmbedError{Kind: "status", Status: resp.StatusCode,
			Err: fmt.Errorf("embedding endpoint returned %d", resp.StatusCode)}
	}
	var parsed embeddingsResponse
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, &EmbedError{Kind: "decode", Err: err}
	}
	if len(parsed.Data) != len(texts) {
		return nil, &EmbedError{Kind: "decode",
			Err: fmt.Errorf("endpoint echoed %d vectors for %d inputs", len(parsed.Data), len(texts))}
	}
	out := make([][]float32, len(texts))
	for _, d := range parsed.Data {
		if d.Index < 0 || d.Index >= len(texts) {
			return nil, &EmbedError{Kind: "decode", Err: fmt.Errorf("vector index %d out of range", d.Index)}
		}
		if len(d.Embedding) != EmbedDim {
			return nil, fmt.Errorf("%w: got %d, want %d", ErrDimMismatch, len(d.Embedding), EmbedDim)
		}
		out[d.Index] = d.Embedding
	}
	for i, v := range out {
		if v == nil {
			return nil, &EmbedError{Kind: "decode", Err: fmt.Errorf("no vector for input %d", i)}
		}
	}
	return out, nil
}
