package db

import (
	"database/sql"
	"errors"
)

// PotAlert is the read-only view of one pot-intel fact node (payload marker
// `pot_signal`). Pot intel is engagement data, never a finding: it stays out
// of the findings table, CVSS and vulnerability counts.
type PotAlert struct {
	ID            int64  `json:"id"`
	Signal        string `json:"signal"`
	Target        string `json:"target"`
	Summary       string `json:"summary"`
	Evidence      string `json:"evidence"`
	CreatedAtUnix int64  `json:"created_at"`
}

// PotAlerts returns the task's pot-intel facts, newest first.
func (d *DB) PotAlerts(taskID int64, limit int) ([]PotAlert, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.Query(`SELECT n.id, n.payload->>'pot_signal', COALESCE(n.payload->>'target',''),
		COALESCE(n.payload->>'summary',''), COALESCE(n.payload->>'evidence',''), EXTRACT(EPOCH FROM n.created_at)::bigint
		FROM exploration_nodes n JOIN tasks t ON t.exploration_id = n.exploration_id
		WHERE t.id=$1 AND n.kind='fact' AND n.payload->>'pot_signal' IS NOT NULL
		ORDER BY n.id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PotAlert{}
	for rows.Next() {
		var a PotAlert
		if err := rows.Scan(&a.ID, &a.Signal, &a.Target, &a.Summary, &a.Evidence, &a.CreatedAtUnix); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// FindPotFactID returns the id of an existing pot-intel fact with the same
// signal+target in this exploration (0 = none): re-reporting the same decoy
// reuses the recorded intel instead of growing the graph.
func (s *ExplorationStore) FindPotFactID(signal, target string) (int64, error) {
	var id int64
	err := s.db.QueryRow(`SELECT id FROM exploration_nodes
		WHERE exploration_id=$1 AND kind='fact' AND payload->>'pot_signal'=$2 AND payload->>'target'=$3
		ORDER BY id LIMIT 1`, s.expID, signal, target).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	return id, nil
}
