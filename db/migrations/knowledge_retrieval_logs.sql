-- db/migrations/knowledge_retrieval_logs.sql
-- depends-on: knowledge_chunks
-- One row per search_knowledge / console retrieval call, hit or not
-- (spec §6.4). query is sanitized by the caller before it lands here.
-- Column trigger_kind instead of the spec's "trigger" to stay clear of the
-- SQL keyword (plan ruling; spec errata block records it).
CREATE TABLE IF NOT EXISTS knowledge_retrieval_logs (
    id           BIGSERIAL PRIMARY KEY,
    query        TEXT NOT NULL,
    mode         TEXT NOT NULL CHECK (mode IN ('semantic','keyword','keyword_fallback')),
    top_k        INT NOT NULL,
    hits         JSONB NOT NULL DEFAULT '[]',
    task_id      BIGINT,
    trigger_kind TEXT NOT NULL CHECK (trigger_kind IN ('agent','console')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_knowledge_retrieval_logs_task
    ON knowledge_retrieval_logs(task_id, id);
