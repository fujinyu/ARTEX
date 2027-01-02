-- db/migrations/knowledge_chunks.sql
-- depends-on: knowledge_docs
-- Chunked text units of a knowledge doc. content is capped at 700 runes by
-- the application layer (db.MaxKnowledgeChunkRunes); ord preserves order.
-- embed_attempts/next_attempt_at carry the back-fill queue lease (same claim
-- shape as notification deliveries: claim bumps attempts + leases the row).
CREATE TABLE IF NOT EXISTS knowledge_chunks (
    id              BIGSERIAL PRIMARY KEY,
    doc_id          BIGINT NOT NULL REFERENCES knowledge_docs(id) ON DELETE CASCADE,
    ord             INT NOT NULL,
    content         TEXT NOT NULL,
    embed_model     TEXT,
    embedded_at     TIMESTAMPTZ,
    embed_attempts  INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (doc_id, ord)
);
CREATE INDEX IF NOT EXISTS idx_knowledge_chunks_pending
    ON knowledge_chunks(id) WHERE embedded_at IS NULL;
-- Embedding column ships in two shapes (spec §5). When the vector type
-- resolves we get a real pgvector column plus an HNSW index over embedded
-- rows only; otherwise a JSONB shadow column keeps the schema complete and
-- the semantic layer stays off via knowledge_vector_available. The startup
-- probe (db/knowledge_vector.go) flips jsonb -> vector when the extension
-- shows up later; shadow rows are never written while the flag is false.
DO $$
BEGIN
    IF to_regtype('vector') IS NOT NULL THEN
        ALTER TABLE knowledge_chunks ADD COLUMN IF NOT EXISTS embedding vector(1024);
        CREATE INDEX IF NOT EXISTS knowledge_chunks_embedding_hnsw
            ON knowledge_chunks USING hnsw (embedding vector_cosine_ops)
            WHERE embedding IS NOT NULL;
    ELSE
        ALTER TABLE knowledge_chunks ADD COLUMN IF NOT EXISTS embedding JSONB;
    END IF;
END
$$;
