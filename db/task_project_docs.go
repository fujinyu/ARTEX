package db

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

var ErrProjectDocNotFound = errors.New("project doc not found")

// ProjectDocsContextLimit caps the per-task block injected into agent prompts.
const ProjectDocsContextLimit = 24 << 10

type TaskProjectDoc struct {
	ID          int64     `json:"id"`
	TaskID      int64     `json:"task_id"`
	Name        string    `json:"name"`
	Ext         string    `json:"ext"`
	ContentText string    `json:"-"`
	ToContext   bool      `json:"to_context"`
	SizeBytes   int64     `json:"size_bytes"`
	CreatedAt   time.Time `json:"created_at"`
}

func (d *DB) AddTaskProjectDoc(taskID int64, name, ext, text string, toContext bool) (int64, error) {
	var id int64
	err := d.QueryRow(`INSERT INTO task_project_docs (task_id, name, ext, content_text, to_context, size_bytes)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`,
		taskID, name, ext, text, toContext, int64(len(text))).Scan(&id)
	return id, err
}

func (d *DB) ListTaskProjectDocs(taskID int64) ([]TaskProjectDoc, error) {
	rows, err := d.Query(`SELECT id, task_id, name, ext, to_context, size_bytes, created_at
		FROM task_project_docs WHERE task_id = $1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskProjectDoc{}
	for rows.Next() {
		var x TaskProjectDoc
		if err := rows.Scan(&x.ID, &x.TaskID, &x.Name, &x.Ext, &x.ToContext, &x.SizeBytes, &x.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (d *DB) GetTaskProjectDoc(id int64) (*TaskProjectDoc, error) {
	var x TaskProjectDoc
	err := d.QueryRow(`SELECT id, task_id, name, ext, content_text, to_context, size_bytes, created_at
		FROM task_project_docs WHERE id = $1`, id).
		Scan(&x.ID, &x.TaskID, &x.Name, &x.Ext, &x.ContentText, &x.ToContext, &x.SizeBytes, &x.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &x, nil
}

func (d *DB) DeleteTaskProjectDoc(taskID, id int64) error {
	tag, err := d.Exec(`DELETE FROM task_project_docs WHERE id = $1 AND task_id = $2`, id, taskID)
	if err != nil {
		return err
	}
	affected, err := tag.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return ErrProjectDocNotFound
	}
	return nil
}

// truncationMarker tells the agent how to reach the omitted remainder.
const truncationMarker = "\n（已截断，完整内容用 read_project_doc 工具按文档 id 读取）"

// ProjectDocsContextBlock concatenates to_context docs of one task, ordered by
// id, truncating at limit bytes on a rune boundary and appending the marker.
func (d *DB) ProjectDocsContextBlock(taskID int64, limit int) (string, error) {
	rows, err := d.Query(`SELECT name, content_text FROM task_project_docs
		WHERE task_id = $1 AND to_context ORDER BY id`, taskID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var b strings.Builder
	truncated := false
	for rows.Next() {
		var name, text string
		if err := rows.Scan(&name, &text); err != nil {
			return "", err
		}
		entry := "【" + name + "】\n" + strings.TrimSpace(text) + "\n\n"
		if limit > 0 && b.Len()+len(entry) > limit {
			room := limit - b.Len()
			if room > 0 {
				b.WriteString(truncateUTF8(entry, room))
			}
			truncated = true
			break
		}
		b.WriteString(entry)
	}
	if err := rows.Err(); err != nil {
		return "", err
	}
	out := strings.TrimRight(b.String(), "\n")
	if truncated {
		out += truncationMarker
	}
	return out, nil
}
