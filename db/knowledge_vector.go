package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
)

// RefreshKnowledgeVectorState is the startup probe behind
// knowledge_vector_available (spec §5/§6): it reads whether the vector type
// resolves and what shape knowledge_chunks.embedding actually has, flips a
// leftover JSONB shadow column to vector(1024) when the extension showed up
// after first boot (shadow rows were never written, so nothing is lost), and
// records the verdict in settings. Called from openWithMigrations under the
// schema advisory lock; must never abort boot.
func (d *DB) RefreshKnowledgeVectorState(ctx context.Context) error {
	var tableMissing bool
	if err := d.QueryRowContext(ctx, `SELECT to_regclass('public.knowledge_chunks') IS NULL`).Scan(&tableMissing); err != nil {
		return err
	}
	if tableMissing {
		return nil // feature tables not created (or dropped): nothing to probe
	}
	var haveType bool
	if err := d.QueryRowContext(ctx, `SELECT to_regtype('vector') IS NOT NULL`).Scan(&haveType); err != nil {
		return err
	}
	var colType string
	err := d.QueryRowContext(ctx, `
		SELECT a.atttypid::regtype::text
		FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid
		WHERE c.relname = 'knowledge_chunks' AND a.attname = 'embedding' AND a.attnum > 0`).Scan(&colType)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("knowledge_chunks.embedding missing after migrations")
	}
	if err != nil {
		return err
	}
	switch {
	case !haveType:
		return d.setVectorAvailableFlag(ctx, false)
	case colType == "jsonb":
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.ExecContext(ctx, `ALTER TABLE knowledge_chunks DROP COLUMN embedding`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `ALTER TABLE knowledge_chunks ADD COLUMN embedding vector(1024)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS knowledge_chunks_embedding_hnsw
			ON knowledge_chunks USING hnsw (embedding vector_cosine_ops)
			WHERE embedding IS NOT NULL`); err != nil {
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		log.Printf("[db] knowledge_chunks.embedding flipped jsonb -> vector(1024)")
		fallthrough
	case colType == "vector":
		return d.setVectorAvailableFlag(ctx, true)
	default:
		return fmt.Errorf("unexpected embedding column type %q", colType)
	}
}

// setVectorAvailableFlag upserts the probe verdict into the settings KV so
// KnowledgeVectorAvailable and the read path agree on the column shape.
func (d *DB) setVectorAvailableFlag(ctx context.Context, avail bool) error {
	v := "false"
	if avail {
		v = "true"
	}
	_, err := d.ExecContext(ctx, `
		INSERT INTO settings(key, value) VALUES ($1, $2)
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
		SettingKnowledgeVectorAvailable, v)
	return err
}
