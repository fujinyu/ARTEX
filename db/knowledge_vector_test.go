package db

import (
	"context"
	"testing"
	"time"
)

// The probe never fails boot and the flag always agrees with the column
// shape, whichever way the local extension resolves (spec §5: boot must not
// depend on pgvector being present).
func TestRefreshKnowledgeVectorStateTracksReality(t *testing.T) {
	d := testDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	if err := d.RefreshKnowledgeVectorState(ctx); err != nil {
		t.Fatalf("probe must not error on a healthy schema: %v", err)
	}
	if err := d.RefreshKnowledgeVectorState(ctx); err != nil {
		t.Fatalf("probe not idempotent: %v", err)
	}
	var vecType bool
	if err := d.QueryRowContext(ctx, `SELECT to_regtype('vector') IS NOT NULL`).Scan(&vecType); err != nil {
		t.Fatal(err)
	}
	avail, err := d.KnowledgeVectorAvailable(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if avail != vecType {
		t.Fatalf("flag=%v but extension resolves=%v", avail, vecType)
	}
	var colType string
	if err := d.QueryRowContext(ctx, `
		SELECT a.atttypid::regtype::text
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		WHERE c.relname = 'knowledge_chunks' AND a.attname = 'embedding' AND a.attnum > 0`).Scan(&colType); err != nil {
		t.Fatal(err)
	}
	if vecType && colType != "vector" {
		t.Fatalf("extension available, column still %q after flip", colType)
	}
	if !vecType && colType != "jsonb" {
		t.Fatalf("extension missing, column is %q", colType)
	}
}
