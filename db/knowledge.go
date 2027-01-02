package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Knowledge base settings keys (spec 2027-01-02-knowledge-rag-design §8,
// snake_case per repo convention; the dotted spec spelling is errata'd in the
// spec file). All values live in the plain settings KV table; the api key is
// sealed via the secretSettingKeys whitelist.
const (
	SettingKnowledgeEmbedMode       = "knowledge_embed_mode"
	SettingKnowledgeEmbedProfileID  = "knowledge_embed_profile_id"
	SettingKnowledgeEmbedBaseURL    = "knowledge_embed_base_url"
	SettingKnowledgeEmbedAPIKey     = "knowledge_embed_api_key"
	SettingKnowledgeEmbedModel      = "knowledge_embed_model"
	SettingKnowledgeVectorAvailable = "knowledge_vector_available"

	// MaxKnowledgeChunkRunes is the hard chunk size (spec §5: ≤700 字符).
	MaxKnowledgeChunkRunes = 700
	// KnowledgeEmbedDim is pinned to the vector(1024) column; changing models
	// of another dimension means re-ingesting, by design (spec §3).
	KnowledgeEmbedDim = 1024
)

var (
	// ErrKnowledgeDocNotFound marks a delete/update on a vanished doc.
	ErrKnowledgeDocNotFound = errors.New("knowledge doc not found")
	// ErrVectorUnavailable marks any touch of the embedding column while the
	// startup probe has not confirmed the vector shape.
	ErrVectorUnavailable = errors.New("pgvector unavailable: knowledge_vector_available is false")
)

// KnowledgeDoc is the persistent row; TaskID is 0 for the global tier.
type KnowledgeDoc struct {
	ID          int64
	Scope       string
	TaskID      int64
	Title       string
	Source      string
	ContentHash string
	Status      string
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// KnowledgeDocView adds per-doc chunk progress for the console list.
type KnowledgeDocView struct {
	KnowledgeDoc
	ChunkCount    int
	EmbeddedCount int
}

// KnowledgeChunk is a claimable queue unit; embedding lives in the column,
// not on this struct. Attempts is the post-claim embed_attempts read back by
// the claim itself, so retry scheduling never needs a second round-trip.
type KnowledgeChunk struct {
	ID       int64
	DocID    int64
	Ord      int
	Content  string
	Attempts int
}

// KnowledgeHit is one retrieval result (Score in [0,1] semantics side).
type KnowledgeHit struct {
	ChunkID int64   `json:"chunk_id"`
	DocID   int64   `json:"doc_id"`
	Title   string  `json:"title,omitempty"`
	Scope   string  `json:"scope,omitempty"`
	Content string  `json:"content,omitempty"`
	Score   float64 `json:"score"`
}

// HashKnowledgeContent fingerprints doc content for idempotent seeding.
func HashKnowledgeContent(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// vectorLiteral encodes a float32 slice in pgvector text format.
func vectorLiteral(vec []float32) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, f := range vec {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.FormatFloat(float64(f), 'g', -1, 32))
	}
	b.WriteByte(']')
	return b.String()
}

// InsertKnowledgeDoc stores a doc and its chunks in one transaction.
// Chunks must already be sized by knowledgebase.ChunkText; anything longer
// than MaxKnowledgeChunkRunes is a caller bug and fails closed.
func (d *DB) InsertKnowledgeDoc(ctx context.Context, doc *KnowledgeDoc, chunks []string) (int64, error) {
	switch doc.Scope {
	case "task":
		if doc.TaskID <= 0 {
			return 0, errors.New("task scope requires a task id")
		}
	case "global":
		doc.TaskID = 0
	default:
		return 0, fmt.Errorf("bad knowledge scope %q", doc.Scope)
	}
	if len(chunks) == 0 {
		return 0, errors.New("knowledge doc needs at least one chunk")
	}
	for i, c := range chunks {
		if utf8.RuneCountInString(c) > MaxKnowledgeChunkRunes {
			return 0, fmt.Errorf("chunk %d exceeds %d runes", i, MaxKnowledgeChunkRunes)
		}
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var id int64
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO knowledge_docs(scope, task_id, title, source, content_hash, status)
		VALUES ($1, NULLIF($2, 0), $3, NULLIF($4, ''), NULLIF($5, ''), COALESCE(NULLIF($6, ''), 'active'))
		RETURNING id`,
		doc.Scope, doc.TaskID, doc.Title, doc.Source, doc.ContentHash, doc.Status).Scan(&id); err != nil {
		return 0, err
	}
	for i, c := range chunks {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO knowledge_chunks(doc_id, ord, content) VALUES ($1, $2, $3)`, id, i, c); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	doc.ID = id
	return id, nil
}

// GlobalKnowledgeDocUnchanged reports the global-tier row that already holds
// this exact (title, hash) pair, so seed/upload callers can skip no-op writes
// without touching manually edited rows (a different hash simply misses).
func (d *DB) GlobalKnowledgeDocUnchanged(ctx context.Context, title, hash string) (int64, bool, error) {
	var id int64
	err := d.QueryRowContext(ctx, `
		SELECT id FROM knowledge_docs
		WHERE scope = 'global' AND title = $1 AND content_hash = $2`, title, hash).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// ListKnowledgeDocs pages docs with chunk progress; scope "" means all tiers.
func (d *DB) ListKnowledgeDocs(ctx context.Context, scope string, limit, offset int) ([]KnowledgeDocView, int, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var where string
	var args []any
	if scope == "global" || scope == "task" {
		where = "WHERE k.scope = $1"
		args = append(args, scope)
	}
	var total int
	if err := d.QueryRowContext(ctx,
		`SELECT count(*) FROM knowledge_docs k `+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := d.QueryContext(ctx, `
		SELECT k.id, k.scope, COALESCE(k.task_id, 0), k.title, k.source, k.content_hash, k.status,
		       k.created_at, k.updated_at,
		       count(c.id), count(c.id) FILTER (WHERE c.embedded_at IS NOT NULL)
		FROM knowledge_docs k
		LEFT JOIN knowledge_chunks c ON c.doc_id = k.id
		`+where+`
		GROUP BY k.id
		ORDER BY k.id DESC
		LIMIT $`+strconv.Itoa(len(args)+1)+` OFFSET $`+strconv.Itoa(len(args)+2),
		append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []KnowledgeDocView
	for rows.Next() {
		var v KnowledgeDocView
		if err := rows.Scan(&v.ID, &v.Scope, &v.TaskID, &v.Title, &v.Source, &v.ContentHash, &v.Status,
			&v.CreatedAt, &v.UpdatedAt, &v.ChunkCount, &v.EmbeddedCount); err != nil {
			return nil, 0, err
		}
		out = append(out, v)
	}
	return out, total, rows.Err()
}

// DeleteKnowledgeDoc removes a doc; chunks cascade, retrieval logs stay for
// the audit trail (hits embed chunk ids, no FK).
func (d *DB) DeleteKnowledgeDoc(ctx context.Context, id int64) error {
	tag, err := d.ExecContext(ctx, `DELETE FROM knowledge_docs WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if n, _ := tag.RowsAffected(); n == 0 {
		return ErrKnowledgeDocNotFound
	}
	return nil
}

// ClaimUnembeddedChunks leases one back-fill batch: it bumps attempts and
// parks rows until the lease expires, mirroring the notification delivery
// claim (db/notification_delivery.go). leaseSecs must exceed the worst
// embedder round-trip so a crashed worker's rows resurface on expiry.
func (d *DB) ClaimUnembeddedChunks(ctx context.Context, batch, leaseSecs int) ([]KnowledgeChunk, error) {
	if batch <= 0 || batch > 64 {
		batch = 16
	}
	if leaseSecs <= 0 {
		leaseSecs = 120
	}
	rows, err := d.QueryContext(ctx, `
		WITH picked AS (
			SELECT id FROM knowledge_chunks
			WHERE embedded_at IS NULL AND (next_attempt_at IS NULL OR next_attempt_at <= now())
			ORDER BY id
			FOR UPDATE SKIP LOCKED
			LIMIT $1
		)
		UPDATE knowledge_chunks k
		SET embed_attempts = embed_attempts + 1,
		    next_attempt_at = now() + make_interval(secs => $2)
		FROM picked
		WHERE k.id = picked.id
		RETURNING k.id, k.doc_id, k.ord, k.content, k.embed_attempts`, batch, leaseSecs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KnowledgeChunk
	for rows.Next() {
		var c KnowledgeChunk
		if err := rows.Scan(&c.ID, &c.DocID, &c.Ord, &c.Content, &c.Attempts); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// SetChunkEmbedding stores a vector for a claimed chunk. It refuses while the
// availability flag is false (the column would be the JSONB shadow) and while
// the dimension does not match the pinned column.
func (d *DB) SetChunkEmbedding(ctx context.Context, id int64, model string, vec []float32) error {
	ok, err := d.KnowledgeVectorAvailable(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return ErrVectorUnavailable
	}
	if len(vec) != KnowledgeEmbedDim {
		return fmt.Errorf("embedding dim %d != column dim %d", len(vec), KnowledgeEmbedDim)
	}
	_, err = d.ExecContext(ctx, `
		UPDATE knowledge_chunks
		SET embedding = $2::vector, embed_model = $3, embedded_at = now(), next_attempt_at = NULL
		WHERE id = $1 AND embedded_at IS NULL`, id, vectorLiteral(vec), model)
	return err
}

// RetryChunkEmbed releases a failed claim early: next_attempt_at = now + backoff.
func (d *DB) RetryChunkEmbed(ctx context.Context, id int64, backoffSecs int) error {
	if backoffSecs < 0 {
		backoffSecs = 0
	}
	_, err := d.ExecContext(ctx, `
		UPDATE knowledge_chunks SET next_attempt_at = now() + make_interval(secs => $2)
		WHERE id = $1 AND embedded_at IS NULL`, id, backoffSecs)
	return err
}

// SkipChunkEmbedForever parks a row out of the queue (model mismatch is a
// configuration fault, not a transient failure; re-ingest fixes it).
func (d *DB) SkipChunkEmbedForever(ctx context.Context, id int64) error {
	_, err := d.ExecContext(ctx, `
		UPDATE knowledge_chunks SET next_attempt_at = 'infinity'::timestamptz
		WHERE id = $1 AND embedded_at IS NULL`, id)
	return err
}

// KnowledgeVectorAvailable reads the probe-maintained availability flag.
func (d *DB) KnowledgeVectorAvailable(ctx context.Context) (bool, error) {
	v, ok, err := d.GetSetting(SettingKnowledgeVectorAvailable)
	if err != nil || !ok {
		return false, err
	}
	return v == "true", nil
}

// KnowledgeSemanticSearch runs the cosine layer across both tiers, filtered
// to rows embedded with the current model so a model switch never mixes
// incomparable vectors (spec §6.2).
func (d *DB) KnowledgeSemanticSearch(ctx context.Context, taskID int64, vec []float32, model string, topK int) ([]KnowledgeHit, error) {
	ok, err := d.KnowledgeVectorAvailable(ctx)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrVectorUnavailable
	}
	if topK <= 0 || topK > 50 {
		topK = 5
	}
	if len(vec) != KnowledgeEmbedDim {
		return nil, fmt.Errorf("query embedding dim %d != column dim %d", len(vec), KnowledgeEmbedDim)
	}
	lit := vectorLiteral(vec)
	rows, err := d.QueryContext(ctx, `
		SELECT c.id, c.doc_id, k.title, k.scope, c.content, 1 - (c.embedding <=> $1::vector)
		FROM knowledge_chunks c JOIN knowledge_docs k ON k.id = c.doc_id
		WHERE c.embedding IS NOT NULL AND c.embed_model = $2
		  AND (k.scope = 'global' OR (k.scope = 'task' AND k.task_id = $3))
		ORDER BY c.embedding <=> $1::vector
		LIMIT $4`, lit, model, taskID, topK)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KnowledgeHit
	for rows.Next() {
		var h KnowledgeHit
		if err := rows.Scan(&h.ChunkID, &h.DocID, &h.Title, &h.Scope, &h.Content, &h.Score); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// LogKnowledgeRetrieval records every search, hit or not (spec §6.4).
func (d *DB) LogKnowledgeRetrieval(ctx context.Context, query, mode string, topK int, hits []KnowledgeHit, taskID int64, kind string) error {
	type logHit struct {
		ChunkID int64   `json:"chunk_id"`
		Score   float64 `json:"score"`
	}
	lh := make([]logHit, 0, len(hits))
	for _, h := range hits {
		lh = append(lh, logHit{h.ChunkID, h.Score})
	}
	raw, err := json.Marshal(lh)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `
		INSERT INTO knowledge_retrieval_logs(query, mode, top_k, hits, task_id, trigger_kind)
		VALUES ($1, $2, $3, $4::jsonb, NULLIF($5, 0), $6)`,
		query, mode, topK, string(raw), taskID, kind)
	return err
}
