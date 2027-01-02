package server

import (
	"log"
	"net/http"
)

// potAlertView is the wire shape of one pot-intel fact (db.PotAlert mapped:
// created_at as unix seconds, evidence already sanitized+bounded at write).
type potAlertView struct {
	ID        int64  `json:"id"`
	Signal    string `json:"signal"`
	Target    string `json:"target"`
	Summary   string `json:"summary"`
	Evidence  string `json:"evidence"`
	CreatedAt int64  `json:"created_at"`
}

// taskPotAlerts lists the task's suspected-honeypot intel (report chapter data).
func (s *Server) taskPotAlerts(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	taskID, err := parseTaskID(idStr)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	if _, ok := s.m.Task(idStr); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	views := []potAlertView{}
	if s.m.pg != nil {
		alerts, err := s.m.pg.PotAlerts(taskID, 200)
		if err != nil {
			log.Printf("[pot] task=%s alerts: %v", idStr, err)
			writeErr(w, http.StatusInternalServerError, "pot alerts unavailable")
			return
		}
		for _, a := range alerts {
			views = append(views, potAlertView{ID: a.ID, Signal: a.Signal, Target: a.Target,
				Summary: a.Summary, Evidence: a.Evidence, CreatedAt: a.CreatedAtUnix})
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": views})
}
