package db

import (
	"context"
	"testing"
	"time"
)

// The whole feature must survive a fresh database that has no pgvector
// extension: the DO block falls back to the JSONB shadow column and every
// other constraint still holds. When the extension IS present (CI with the
// pgvector image) the same assertions run on the vector shape.
func TestKnowledgeSchemaShape(t *testing.T) {
	d := openScratchMigratedDB(t, "knowledge_shape")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var vecType bool
	if err := d.QueryRowContext(ctx, `SELECT to_regtype('vector') IS NOT NULL`).Scan(&vecType); err != nil {
		t.Fatal(err)
	}
	var colType string
	if err := d.QueryRowContext(ctx, `
		SELECT a.atttypid::regtype::text
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		WHERE c.relname = 'knowledge_chunks' AND a.attname = 'embedding' AND a.attnum > 0`).Scan(&colType); err != nil {
		t.Fatal(err)
	}
	t.Logf("pgvector present=%v, embedding column type=%q", vecType, colType)
	if vecType && colType != "vector" {
		t.Fatalf("extension present but embedding column is %q", colType)
	}
	if !vecType && colType != "jsonb" {
		t.Fatalf("extension absent but embedding column is %q (want jsonb shadow)", colType)
	}
}

func TestKnowledgeDocsConstraints(t *testing.T) {
	d := openScratchMigratedDB(t, "knowledge_docs")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// scope/task_id pairing is a table CHECK, not app convention.
	if _, err := d.ExecContext(ctx,
		`INSERT INTO knowledge_docs(scope, title, content_hash) VALUES ('task','t','h')`); err == nil {
		t.Fatal("task scope without task_id accepted")
	}
	// tasks.exploration_id is NOT NULL UNIQUE (schema.sql), so the minimal
	// task fixture starts from an exploration row (see task_scope_egress_test).
	var expID, taskID int64
	if err := d.QueryRowContext(ctx, `INSERT INTO explorations(goal) VALUES ('kd1') RETURNING id`).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRowContext(ctx, `INSERT INTO tasks(description, goal, exploration_id) VALUES ('kd1','g',$1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = d.ExecContext(context.Background(), `DELETE FROM tasks WHERE id=$1`, taskID) }()
	if _, err := d.ExecContext(ctx,
		`INSERT INTO knowledge_docs(scope, task_id, title, content_hash) VALUES ('global',$1,'g','h')`, taskID); err == nil {
		t.Fatal("global scope with task_id accepted")
	}

	// Global tier dedups on (title, content_hash); task tier does not.
	if _, err := d.ExecContext(ctx,
		`INSERT INTO knowledge_docs(scope, title, content_hash) VALUES ('global','dup','h1')`); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.ExecContext(context.Background(), `DELETE FROM knowledge_docs WHERE title='dup'`)
		_, _ = d.ExecContext(context.Background(), `DELETE FROM knowledge_docs WHERE task_id=$1`, taskID)
	}()
	if _, err := d.ExecContext(ctx,
		`INSERT INTO knowledge_docs(scope, title, content_hash) VALUES ('global','dup','h1')
		 ON CONFLICT (title, content_hash) WHERE scope = 'global' DO NOTHING`); err != nil {
		t.Fatalf("conflict target must match the partial unique index: %v", err)
	}
	var n int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM knowledge_docs WHERE title='dup'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("global upsert inflated to %d", n)
	}
	if _, err := d.ExecContext(ctx,
		`INSERT INTO knowledge_docs(scope, task_id, title, content_hash) VALUES ('task',$1,'dup','h1')`, taskID); err != nil {
		t.Fatalf("task-tier duplicate of a global pair rejected: %v", err)
	}

	// chunks: UNIQUE(doc_id, ord) and FK cascade.
	var docID int64
	if err := d.QueryRowContext(ctx, `SELECT id FROM knowledge_docs WHERE title='dup' AND scope='global'`).Scan(&docID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx,
		`INSERT INTO knowledge_chunks(doc_id, ord, content) VALUES ($1, 0, 'a')`, docID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx,
		`INSERT INTO knowledge_chunks(doc_id, ord, content) VALUES ($1, 0, 'b')`, docID); err == nil {
		t.Fatal("duplicate (doc_id, ord) accepted")
	}
	if _, err := d.ExecContext(ctx, `DELETE FROM knowledge_docs WHERE id=$1`, docID); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM knowledge_chunks WHERE doc_id=$1`, docID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("chunks survived doc delete: %d", n)
	}
}

func TestProjectDocKnowledgeLinkColumn(t *testing.T) {
	d := openScratchMigratedDB(t, "kdoc_link")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var typ string
	err := d.QueryRowContext(ctx, `
		SELECT a.atttypid::regtype::text
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		WHERE c.relname = 'task_project_docs' AND a.attname = 'knowledge_doc_id' AND a.attnum > 0`).Scan(&typ)
	if err != nil {
		t.Fatalf("link column missing: %v", err)
	}
	// regtype::text renders BIGINT as "bigint" (the brief's "int8" is the
	// pgx-side alias, not what this catalog query returns).
	if typ != "bigint" {
		t.Fatalf("knowledge_doc_id type = %q", typ)
	}
}
