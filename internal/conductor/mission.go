package conductor

import (
	"context"
	"time"

	"github.com/pratik90908/ARES/internal/validate"
)

// Mission is a durable, assessment-owned pack experiment. It mirrors the
// closed hunt action surface without depending on the legacy global queue.
type Mission struct {
	Pack          string `json:"pack"`
	Target        string `json:"target"`
	Method        string `json:"method,omitempty"`
	Body          string `json:"body,omitempty"`
	Param         string `json:"param,omitempty"`
	Where         string `json:"where,omitempty"`
	IdentityA     string `json:"identity_a,omitempty"`
	IdentityB     string `json:"identity_b,omitempty"`
	Stage         string `json:"stage,omitempty"`
	AllowEscalate bool   `json:"allow_escalate,omitempty"`
	ClientID      string `json:"client_id,omitempty"`
	MaxPayloads   int    `json:"max_payloads,omitempty"`
	// Scientific provenance identifiers are assigned by the assessment
	// controller. Packs remain unaware of storage and execute the same mission.
	ObservationID string `json:"observation_id,omitempty"`
	HypothesisID  string `json:"hypothesis_id,omitempty"`
	ExperimentID  string `json:"experiment_id,omitempty"`
}

type MissionResult struct {
	OK            bool           `json:"ok"`
	Pack          string         `json:"pack"`
	Result        map[string]any `json:"result,omitempty"`
	FindingID     string         `json:"finding_id,omitempty"`
	FindingStatus string         `json:"finding_status,omitempty"`
	Promoted      bool           `json:"promoted"`
	Skipped       string         `json:"skipped,omitempty"`
	BlockedOn     string         `json:"blocked_on,omitempty"`
	Error         string         `json:"error,omitempty"`
}

// ExecuteMission runs one focused pack and challenges any resulting finding.
// Validation remains a separate assessment task so discovery and proof do not
// share the same worker state.
func ExecuteMission(ctx context.Context, d Deps, m Mission) MissionResult {
	r := MissionResult{OK: true, Pack: m.Pack}
	compact, fid, status, promoted, skipped, blocked, err := runPack(ctx, d, m.Pack, m.Target, m.Method, m.Body, m.Param, m.Where, m.IdentityA, m.IdentityB, m.Stage, m.AllowEscalate, m.ClientID, m.MaxPayloads)
	r.Result, r.FindingID, r.FindingStatus = compact, fid, status
	r.Promoted, r.Skipped, r.BlockedOn = promoted, skipped, blocked
	if err != nil {
		r.OK = false
		r.Error = err.Error()
	}
	if fid != "" && d.DB != nil {
		if f, getErr := d.DB.GetFinding(ctx, fid); getErr == nil {
			verdict := validate.ChallengeFinding(f)
			validate.ApplyChallenge(&f, verdict)
			f.UpdatedAt = time.Now().UTC()
			_ = d.DB.UpsertFinding(ctx, f)
			r.FindingStatus = f.Status
		}
	}
	return r
}
