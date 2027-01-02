package knowledgebase

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

type embedReq struct {
	Model string   `json:"model"`
	Input []string `json:"input"`
}

func fakeTEI(t *testing.T, dim int, status int) (*httptest.Server, *embedReq, *string) {
	t.Helper()
	var got embedReq
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/embeddings" {
			t.Errorf("path = %s", r.URL.Path)
		}
		auth = r.Header.Get("Authorization")
		body, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(body, &got)
		if status != 0 {
			http.Error(w, "boom", status)
			return
		}
		data := make([]struct {
			Index     int       `json:"index"`
			Embedding []float32 `json:"embedding"`
		}, len(got.Input))
		for i := range data {
			data[i].Index = len(got.Input) - 1 - i // shuffle: client must restore order
			data[i].Embedding = make([]float32, dim)
			data[i].Embedding[0] = float32(i)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	}))
	return srv, &got, &auth
}

func TestEmbedHappyPath(t *testing.T) {
	srv, got, auth := fakeTEI(t, EmbedDim, 0)
	defer srv.Close()
	vecs, err := Embed(context.Background(), EmbedTarget{BaseURL: srv.URL, APIKey: "k", Model: "bge-m3"}, []string{"a", "b"})
	if err != nil {
		t.Fatal(err)
	}
	if got.Model != "bge-m3" || len(got.Input) != 2 {
		t.Fatalf("request wrong: %+v", *got)
	}
	if *auth != "Bearer k" {
		t.Fatalf("auth = %q", *auth)
	}
	if len(vecs) != 2 || len(vecs[0]) != EmbedDim || vecs[0][0] != 1 || vecs[1][0] != 0 {
		t.Fatalf("order not restored by index: %v", vecs)
	}
}

func TestEmbedErrorsAreClassified(t *testing.T) {
	srv, _, _ := fakeTEI(t, EmbedDim, http.StatusInternalServerError)
	defer srv.Close()
	_, err := Embed(context.Background(), EmbedTarget{BaseURL: srv.URL, Model: "m"}, []string{"x"})
	var ee *EmbedError
	if !errors.As(err, &ee) || ee.Status != 500 {
		t.Fatalf("status error not surfaced: %v", err)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not json"))
	}))
	defer bad.Close()
	if _, err := Embed(context.Background(), EmbedTarget{BaseURL: bad.URL, Model: "m"}, []string{"x"}); err == nil {
		t.Fatal("garbage response accepted")
	}

	short := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"index":0,"embedding":[1,2,3]}]}`))
	}))
	defer short.Close()
	_, err = Embed(context.Background(), EmbedTarget{BaseURL: short.URL, Model: "m"}, []string{"x"})
	if !errors.Is(err, ErrDimMismatch) {
		t.Fatalf("dim drift err=%v", err)
	}
}

func TestEmbedConfigGuards(t *testing.T) {
	if _, err := Embed(context.Background(), EmbedTarget{Model: "m"}, []string{"x"}); err == nil {
		t.Fatal("empty base url accepted")
	}
	if _, err := Embed(context.Background(), EmbedTarget{BaseURL: "http://x"}, []string{"x"}); err == nil {
		t.Fatal("empty model accepted")
	}
	if _, err := Embed(context.Background(), EmbedTarget{BaseURL: "http://x", Model: "m"}, nil); err == nil {
		t.Fatal("empty input accepted")
	}
}
