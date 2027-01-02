package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"sync"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dataenvelope"
)

// potGate holds the per-task HITL state of the suspected-honeypot approval:
// decidedContinue marks a task whose first card was answered "keep digging"
// (later pots record intel only); asking is the in-flight claim so N concurrent
// workers yield exactly one card. Both are process-local: after a restart the
// first new pot of the task cards once more — the conservative direction.
type potGate struct {
	decidedContinue sync.Map // task id string -> true
	asking          sync.Map // task id string -> true (in-flight claim)
}

func (g *potGate) claim(taskID string) bool {
	if v, _ := g.decidedContinue.Load(taskID); v == true {
		return false
	}
	_, loaded := g.asking.LoadOrStore(taskID, true)
	return !loaded
}

func (g *potGate) finish(taskID string, cont bool) {
	g.asking.Delete(taskID)
	if cont {
		g.decidedContinue.Store(taskID, true)
	}
}

// potAskTimeoutSeconds bounds the approval card; a timeout is an abandon.
const potAskTimeoutSeconds = 1800

func potAskDecision(card string) intercept.Decision {
	return intercept.Decision{
		Action:         "ask",
		Message:        card,
		TimeoutEnabled: true,
		TimeoutSeconds: potAskTimeoutSeconds,
		TimeoutAction:  "deny", // no answer in 30 min = abandon
		HumanOnly:      true,   // Turbo must never auto-accept an abandon-the-target call
	}
}

// approvePotDecision is the agent-side PotApprover: true = keep digging,
// false = abandoned (the task is paused). Self-gating: non-anti-pot tasks,
// tasks whose first card was answered "continue", and concurrent callers
// while one card is in flight all return true without blocking. The ctx must
// be the tool-run ctx: HandleAsk reads the task scope and activity emitter
// from it, so it is passed through unchanged.
func (s *Server) approvePotDecision(ctx context.Context, taskID int64, input []byte) bool {
	id := strconv.FormatInt(taskID, 10)
	task, ok := s.m.Task(id)
	if !ok || !task.AntiPot {
		return true
	}
	if s.m.interceptor == nil || !s.pot.claim(id) {
		return true
	}
	dec := potAskDecision(potCardMessage(input))
	cont := s.m.interceptor.HandleAsk(ctx, 0, dec, "report_suspected_pot", potCardInput(input))
	s.pot.finish(id, cont)
	if !cont {
		if _, err := s.applyTaskControlWithCause(task, "pause", agent.AbortPotAbandoned); err != nil {
			log.Printf("[pot] task %s abandon pause: %v", id, err)
		}
	}
	return cont
}

// potCardMessage renders the operator-facing card text from the tool input.
// The evidence quotes target-side content: sanitize and bound it (truncation
// never cuts a rune).
func potCardMessage(input []byte) string {
	var a struct{ Signal, Target, Evidence, Summary string }
	_ = json.Unmarshal(input, &a)
	ev := dataenvelope.SanitizeUntrustedText(a.Evidence)
	const cap = 512
	if len(ev) > cap {
		n := cap
		for n > 0 && !utf8.RuneStart(ev[n]) {
			n--
		}
		ev = ev[:n] + "…"
	}
	return fmt.Sprintf("疑似蜜罐/反制诱饵（%s）@ %s\n%s\n继续挖=放行本 worker；放弃/超时30分钟=暂停整个任务。", a.Signal, a.Target, ev)
}

// potCardInput is the sanitized input stored with the pending approval row.
func potCardInput(input []byte) []byte {
	var a struct{ Signal, Target, Evidence, Summary string }
	_ = json.Unmarshal(input, &a)
	clean, _ := json.Marshal(map[string]string{
		"signal":   a.Signal,
		"target":   a.Target,
		"evidence": dataenvelope.SanitizeUntrustedText(a.Evidence),
		"summary":  dataenvelope.SanitizeUntrustedText(a.Summary),
	})
	return clean
}
