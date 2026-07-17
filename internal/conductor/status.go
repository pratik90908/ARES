package conductor

import (
	"context"
	"fmt"
	"strings"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/hunt"
	"github.com/pratik90908/ARES/internal/identity"
	"github.com/pratik90908/ARES/internal/memory"
	"github.com/pratik90908/ARES/internal/validate"
)

// StatusReport is the single agent-facing snapshot: where am I, what's blocked, what next.
type StatusReport struct {
	OK            bool             `json:"ok"`
	HypCounts     map[string]int   `json:"hyp_counts"`
	QueuedTop     []map[string]any `json:"queued_top,omitempty"`
	Blocked       []map[string]any `json:"blocked,omitempty"`
	Identities    []map[string]any `json:"identities,omitempty"`
	IdentityReady bool             `json:"identity_ready"`
	Findings      []map[string]any `json:"findings_open,omitempty"`
	ProofGaps     []map[string]any `json:"proof_gaps,omitempty"`
	Memory        []map[string]any `json:"memory_highlights,omitempty"`
	Assessments   []map[string]any `json:"assessments,omitempty"`
	NextActions   []string         `json:"next_actions"`
	Summary       string           `json:"summary"`
}

// Status builds a compact engagement dashboard for one agent turn.
func Status(ctx context.Context, db *database.DB, h *hunt.Engine, lab *identity.Lab, mem *memory.Store) (StatusReport, error) {
	rep := StatusReport{OK: true, NextActions: []string{}}
	if h != nil {
		counts, err := h.Counts(ctx)
		if err != nil {
			return rep, err
		}
		rep.HypCounts = counts
		if queued, err := h.List(ctx, "queued", 5); err == nil {
			for _, q := range queued {
				rep.QueuedTop = append(rep.QueuedTop, q.Compact())
			}
		}
		if blocked, err := h.List(ctx, "blocked", 10); err == nil {
			for _, b := range blocked {
				rep.Blocked = append(rep.Blocked, b.Compact())
			}
		}
	}
	if lab != nil {
		ids, err := lab.List(ctx)
		if err == nil {
			ready := 0
			for _, id := range ids {
				hasSess := id.SessionID != ""
				if hasSess {
					ready++
				}
				rep.Identities = append(rep.Identities, map[string]any{
					"id": id.ID, "role": id.Role, "label": id.Label,
					"session": id.SessionID, "bound": hasSess,
				})
			}
			rep.IdentityReady = ready >= 2
		}
	}
	if db != nil {
		if assessments, err := db.ListAssessments(ctx, "", 5); err == nil {
			for _, a := range assessments {
				counts, _ := db.AssessmentTaskCounts(ctx, a.ID)
				rep.Assessments = append(rep.Assessments, map[string]any{
					"id": a.ID, "target": a.Target, "state": a.Status, "phase": a.Phase,
					"queued": counts["queued"], "running": counts["running"], "completed": counts["completed"], "failed": counts["failed"],
				})
			}
		}
		// open findings needing work
		for _, st := range []string{"needs_human", "candidate"} {
			fs, err := db.ListFindings(ctx, st, 15)
			if err != nil {
				continue
			}
			for _, f := range fs {
				proof := validate.EvaluateProof(f, nil)
				item := map[string]any{
					"id": f.ID, "status": f.Status, "severity": f.Severity,
					"title": f.Title, "proven": proof.Proven, "can_validate": proof.CanValidate,
					"proof_summary": proof.Summary,
				}
				rep.Findings = append(rep.Findings, item)
				if !proof.Proven {
					rep.ProofGaps = append(rep.ProofGaps, map[string]any{
						"id": f.ID, "gaps": proof.Gaps, "next": firstNonEmpty(proof.NextActions),
					})
				}
			}
		}
	}
	if mem != nil {
		facts, _ := mem.List("", 8)
		for _, f := range facts {
			rep.Memory = append(rep.Memory, map[string]any{
				"kind": f.Kind, "key": f.Key, "value": f.Value, "asset": f.Asset,
			})
		}
	}

	// Next actions (priority ordered)
	activeAssessment := ""
	for _, a := range rep.Assessments {
		state, _ := a["state"].(string)
		if state == "running" || state == "paused" || state == "created" {
			activeAssessment, _ = a["id"].(string)
			break
		}
	}
	if activeAssessment != "" {
		rep.NextActions = append(rep.NextActions, "ares assessment status "+activeAssessment+" --events 8")
	} else if rep.HypCounts["queued"] > 0 {
		rep.NextActions = append(rep.NextActions,
			fmt.Sprintf("ares hunt auto --max %d   # tick until blocked/finding/empty", min(10, rep.HypCounts["queued"])))
	} else if rep.HypCounts["blocked"] > 0 && !rep.IdentityReady {
		rep.NextActions = append(rep.NextActions,
			"ares session bootstrap --cookie '…' --label user-a   # then identity bind",
			"ares identity bootstrap --role user --label a --cookie '…'",
			"ares hunt requeue --session   # after dual identities bound",
		)
	} else if rep.HypCounts["blocked"] > 0 && rep.IdentityReady {
		rep.NextActions = append(rep.NextActions, "ares hunt requeue --session && ares hunt auto")
	} else {
		rep.NextActions = append(rep.NextActions,
			"ares hunt seed --from inject --target URL --mode critical   # semantic seed")
	}
	for _, g := range rep.ProofGaps {
		if id, ok := g["id"].(string); ok {
			rep.NextActions = append(rep.NextActions, "ares finding retest "+id)
		}
	}
	if len(rep.Findings) > 0 {
		for _, f := range rep.Findings {
			if proven, _ := f["proven"].(bool); proven {
				if id, ok := f["id"].(string); ok {
					rep.NextActions = append(rep.NextActions, "ares finding approve "+id+"  # technical proof complete")
				}
			}
		}
	}

	// Summary
	var parts []string
	parts = append(parts, fmt.Sprintf("queue=%d blocked=%d", rep.HypCounts["queued"], rep.HypCounts["blocked"]))
	assessmentQueued, assessmentRunning := 0, 0
	for _, a := range rep.Assessments {
		if n, ok := a["queued"].(int); ok {
			assessmentQueued += n
		}
		if n, ok := a["running"].(int); ok {
			assessmentRunning += n
		}
	}
	if len(rep.Assessments) > 0 {
		parts = append(parts, fmt.Sprintf("assessment_queue=%d running=%d", assessmentQueued, assessmentRunning))
	}
	parts = append(parts, fmt.Sprintf("open_findings=%d", len(rep.Findings)))
	parts = append(parts, fmt.Sprintf("identities=%d ready=%v", len(rep.Identities), rep.IdentityReady))
	if len(rep.ProofGaps) > 0 {
		parts = append(parts, fmt.Sprintf("unproven=%d", len(rep.ProofGaps)))
	}
	rep.Summary = strings.Join(parts, " · ")
	if len(rep.NextActions) > 0 {
		rep.Summary += " → " + rep.NextActions[0]
	}
	return rep, nil
}

func firstNonEmpty(ss []string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
