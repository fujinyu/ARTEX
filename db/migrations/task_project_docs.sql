-- db/migrations/task_project_docs.sql
-- Operator-provided project documents (authorization letters, scope, scoring
-- rules) bound to a task; extracted text is injected into agent context.
CREATE TABLE IF NOT EXISTS task_project_docs (
    id           BIGSERIAL PRIMARY KEY,
    task_id      BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    ext          TEXT NOT NULL,
    content_text TEXT NOT NULL,
    to_context   BOOLEAN NOT NULL DEFAULT true,
    size_bytes   BIGINT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_project_docs_task ON task_project_docs(task_id, id);
