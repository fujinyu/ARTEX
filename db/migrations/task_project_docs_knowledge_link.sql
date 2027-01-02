-- db/migrations/task_project_docs_knowledge_link.sql
-- depends-on: knowledge_docs
-- Traceability pointer written by the "转入知识库" action (spec §5.4): the
-- to_context hard-injection channel stays untouched; this column only records
-- the knowledge doc a project doc was promoted into.
ALTER TABLE task_project_docs
    ADD COLUMN IF NOT EXISTS knowledge_doc_id BIGINT
    REFERENCES knowledge_docs(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_task_project_docs_kdoc
    ON task_project_docs(knowledge_doc_id) WHERE knowledge_doc_id IS NOT NULL;
