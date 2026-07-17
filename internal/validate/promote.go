package validate

import (
	"context"
	"fmt"
	"strings"

	"github.com/pratik90908/ARES/internal/candidate"
	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/impact"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/repro"
)

// PromoteOpts controls auto-finding creation.
type PromoteOpts struct {
	// AllowRecon permits recon-class findings (default false).
	AllowRecon bool
	// Force bypasses gates (logged via tags).
	Force bool
	// Repro is attached for live prove.
	Repro *repro.Spec
}

// PromoteResult is what packs get back after trying to create a finding.
type PromoteResult struct {
	Created  bool           `json:"created"`
	Finding  *model.Finding `json:"finding,omitempty"`
	Decision Decision       `json:"decision"`
	Skipped  string         `json:"skipped,omitempty"`
}

// Promote creates a finding only if impact gates pass.
func Promote(ctx context.Context, db *database.DB, sig Signal, title, impactText, reproText string, evidence []string, opts PromoteOpts) (PromoteResult, error) {
	dec := Evaluate(sig)
	res := PromoteResult{Decision: dec}

	if opts.Force {
		dec.AllowCandidate = true
		if dec.Impact == impact.None || dec.Impact == impact.Recon {
			dec.Impact = impact.UnauthRead // force still needs a class
		}
		dec.Reason = "forced promotion"
	}

	if !opts.Force {
		if dec.Impact == impact.Recon && !opts.AllowRecon {
			res.Skipped = "recon_not_reportable"
			return res, nil
		}
		if !dec.AllowCandidate {
			res.Skipped = dec.Reason
			return res, nil
		}
	}

	sev := impact.ClampSeverity(sig.Severity, dec.Impact)
	if sev == "" {
		sev = dec.Impact.MaxSeverity()
	}
	fp := dec.Fingerprint
	if fp == "" {
		fp = Fingerprint(string(dec.Impact), sig.Target, sig.Param, sig.Class)
	}

	sc := candidate.Scored{
		Title: title, Severity: sev, Asset: sig.Target,
		Confidence: dec.Confidence, Reason: sig.Reason,
		Tags: []string{
			sig.Pack, sig.Class, impact.Tag(dec.Impact),
			"pack:" + sig.Pack,
		},
		DedupKey: fp,
	}
	if sig.Param != "" {
		sc.Tags = append(sc.Tags, "param:"+sig.Param)
	}
	if sig.Confirmed {
		sc.Tags = append(sc.Tags, "confirmed")
	}
	if opts.Force {
		sc.Tags = append(sc.Tags, "force_promoted")
	}

	// Status: high-impact starts as needs_human; medium may be candidate
	status := "candidate"
	if dec.Impact == impact.RCE || dec.Impact == impact.ObjectAuthz || dec.Impact == impact.AuthBypass ||
		dec.Impact == impact.PrivilegeEsc || dec.Impact == impact.AccountTakeover ||
		sev == "high" || sev == "critical" {
		status = "needs_human"
	}
	if dec.Impact == impact.Phishing {
		status = "needs_human" // require Location prove
	}

	f := candidate.ToFinding(sc, evidence)
	f.Status = status
	f.DedupKey = fp
	if impactText != "" {
		f.Impact = impactText + " | " + dec.Impact.Description()
	} else {
		f.Impact = dec.Impact.Description()
	}
	f.Reproduction = reproText
	if opts.Repro != nil {
		if opts.Repro.Pack == "" {
			opts.Repro.Pack = sig.Pack
		}
		if opts.Repro.Target == "" {
			opts.Repro.Target = sig.Target
		}
		if opts.Repro.Param == "" {
			opts.Repro.Param = sig.Param
		}
		if opts.Repro.Class == "" {
			opts.Repro.Class = sig.Class
		}
		f.Reproduction = repro.Attach(reproText, *opts.Repro)
	}
	f.Description = sig.Reason + fmt.Sprintf(" [impact=%s gates=ok]", dec.Impact)

	if db != nil {
		if existing, ok, err := db.FindFindingByDedup(ctx, fp); err == nil && ok {
			// merge evidence ids
			existing.EvidenceIDs = mergeIDs(existing.EvidenceIDs, evidence)
			existing.UpdatedAt = f.UpdatedAt
			_ = db.UpsertFinding(ctx, existing)
			res.Finding = &existing
			res.Created = false
			res.Skipped = "duplicate_fingerprint"
			return res, nil
		}
		if err := db.UpsertFinding(ctx, f); err != nil {
			return res, err
		}
	}
	res.Finding = &f
	res.Created = true
	return res, nil
}

func mergeIDs(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range append(a, b...) {
		if x == "" || seen[x] {
			continue
		}
		seen[x] = true
		out = append(out, x)
	}
	return out
}

// ShouldPromoteQuick is a pack helper: confirmed + non-recon class.
func ShouldPromoteQuick(class string, tags []string, confirmed bool, confidence float64) bool {
	imp := impact.FromOracle(class, tags, confirmed)
	if !imp.Reportable() {
		return false
	}
	if confidence < imp.MinConfidence() {
		return false
	}
	if strings.HasPrefix(class, "reflect") && class != "reflect_ctx" {
		return false
	}
	return confirmed || class == "reflect_ctx" || class == "bola" || class == "missing_auth" || class == "oauth"
}
