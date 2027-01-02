-- db/migrations/knowledge_docs.sql
-- Batch-5 RAG: two-tier knowledge documents. scope 'global' is the shared
-- library; scope 'task' is bound to one task. Retrieval predicates span both
-- tiers in a single query (spec 2027-01-02-knowledge-rag-design §5).
CREATE TABLE IF NOT EXISTS knowledge_docs (
    id           BIGSERIAL PRIMARY KEY,
    scope        TEXT NOT NULL CHECK (scope IN ('global','task')),
    task_id      BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    title        TEXT NOT NULL,
    source       TEXT NOT NULL DEFAULT 'manual'
                 CHECK (source IN ('manual','upload','seed','project_doc')),
    content_hash TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','archived')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((scope = 'task') = (task_id IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS idx_knowledge_docs_scope ON knowledge_docs(scope, id);
CREATE INDEX IF NOT EXISTS idx_knowledge_docs_task  ON knowledge_docs(task_id, id);
-- Global-tier idempotent upsert target: re-seeding the same content never
-- inflates rows, and manual edits (new hash) surface as new rows instead of
-- overwriting. Scoped to global because task-tier docs may repeat freely.
CREATE UNIQUE INDEX IF NOT EXISTS uq_knowledge_docs_global
    ON knowledge_docs(title, content_hash) WHERE scope = 'global';
-- DROP first so a replay over an existing schema stays idempotent (same
-- pattern as 0005/0011/0028; migrations must survive history re-runs).
DROP TRIGGER IF EXISTS knowledge_docs_set_updated_at ON knowledge_docs;
CREATE TRIGGER knowledge_docs_set_updated_at BEFORE UPDATE ON knowledge_docs
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
