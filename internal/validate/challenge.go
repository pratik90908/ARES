package validate

import (
	"fmt"
	"strings"

	"github.com/pratik90908/ARES/internal/impact"
	"github.com/pratik90908/ARES/internal/model"
)

// ChallengeVerdict is the skeptic outcome for a finding.
// Verdict values: reject | awaiting_proof | needs_human
// Challenge NEVER sets NewStatus=validated — only proof checklist + (when required) human approve.
type ChallengeVerdict struct {
	FindingID   string       `json:"finding_id"`
	Verdict     string       `json:"verdict"` // reject|awaiting_proof|needs_human
	Impact      impact.Class `json:"impact"`
	Severity    string       `json:"severity"`
	Confidence  float64      `json:"confidence"`
	Gates       []GateResult `json:"gates"`
	Reason      string       `json:"reason"`
	Fingerprint string       `json:"fingerprint"`
	NewStatus   string       `json:"new_status"` // rejected|needs_human|candidate  (never validated here)
	ProofHint   string       `json:"proof_hint,omitempty"`
}

// ChallengeFinding re-evaluates a finding with impact gates (skeptical).
// Does not re-fire HTTP by itself — uses finding metadata/tags/class.
// Live re-fire + concrete checklist belong in Retest/Prove.
// IMPORTANT: never auto-validates. Gates OK ⇒ awaiting_proof, not validated.
func ChallengeFinding(f model.Finding) ChallengeVerdict {
	class, pack, param := inferFromFinding(f)
	sig := Signal{
		Class:       class,
		Pack:        pack,
		Tags:        f.Tags,
		Confirmed:   f.Confidence >= 0.75 || hasTag(f.Tags, "confirmed"),
		Confidence:  f.Confidence,
		Severity:    f.Severity,
		Target:      f.Asset,
		Param:       param,
		Reason:      f.Description,
		HasEvidence: len(f.EvidenceIDs) > 0,
		HasRepro:    strings.TrimSpace(f.Reproduction) != "",
	}
	// Heuristics from description for cors/redirect incomplete proofs
	low := strings.ToLower(f.Description + " " + f.Title + " " + f.Impact)
	if strings.Contains(low, "preflight") && strings.Contains(low, "cors") {
		sig.PreflightACAO = "https://evil.example" // marked as preflight-only path
		sig.Class = "cors"
		sig.Tags = append(sig.Tags, "cors")
	}
	if strings.Contains(low, "only options") || strings.Contains(low, "preflight only") {
		sig.ResponseACAO = "" // force fail response gate
		sig.Class = "cors"
	}
	if strings.Contains(low, "schema") || strings.Contains(low, "introspection") || strings.Contains(low, "validation error") {
		sig.Class = "graphql"
		sig.Pack = "inject.graphql"
	}
	// ROPC / password grant misconfig → auth surface, not open redirect
	if strings.Contains(low, "password credentials") || strings.Contains(low, "ropc") ||
		strings.Contains(low, "grant_type=password") || hasTag(f.Tags, "ropc") {
		sig.Class = "jwt" // reuse auth_bypass impact path (high confidence misconfig)
		sig.Pack = "auth.oidc"
		sig.Confirmed = true
		sig.Tags = append(sig.Tags, "auth", "ropc")
	} else if strings.Contains(low, "returnuri") || strings.Contains(low, "redirect_uri") || strings.Contains(low, "open redirect") {
		sig.Class = "oauth"
		sig.ExternalAccepted = strings.Contains(low, "external") || strings.Contains(low, "evil") || strings.Contains(low, "accept")
		sig.FormReflectsEvil = sig.ExternalAccepted
	}

	dec := Evaluate(sig)
	v := ChallengeVerdict{
		FindingID: f.ID, Impact: dec.Impact, Severity: dec.Severity,
		Confidence: dec.Confidence, Gates: dec.Gates, Fingerprint: dec.Fingerprint,
		Reason: dec.Reason,
	}

	// Reject recon / none / failed gates — not bugs
	if dec.Impact == impact.Recon || dec.Impact == impact.None || !dec.AllowCandidate {
		v.Verdict = "reject"
		v.NewStatus = "rejected"
		if dec.Impact == impact.Recon {
			v.Reason = "recon-only signal — not security impact (use memory/hunt, not findings)"
		}
		return v
	}

	// Gates passed ⇒ still not validated. Require live proof checklist.
	// High-blast classes: needs_human; lower: candidate awaiting proof.
	v.ProofHint = fmt.Sprintf("ares finding retest %s  # close proof gaps until proven=true", f.ID)
	if NeedsHumanApprove(dec.Impact) {
		v.Verdict = "needs_human"
		v.NewStatus = "needs_human"
		v.Reason = "gates OK — concrete live proof + human approve required (no auto-validate): " + string(dec.Impact)
		return v
	}
	// Lower reportable (e.g. unauth_read XSS/SQLi): still awaiting_proof, never auto-validated
	v.Verdict = "awaiting_proof"
	v.NewStatus = "candidate"
	v.Reason = "gates OK — run live retest until proof checklist complete; no ifs, only demonstrated impact"
	return v
}

// ApplyChallenge updates finding fields from verdict (caller persists).
func ApplyChallenge(f *model.Finding, v ChallengeVerdict) {
	f.Status = v.NewStatus
	f.Severity = v.Severity
	f.Confidence = v.Confidence
	// ensure impact tag
	f.Tags = stripImpactTags(f.Tags)
	f.Tags = append(f.Tags, impact.Tag(v.Impact))
	f.Tags = append(f.Tags, "challenge:"+v.Verdict)
	if v.Fingerprint != "" {
		// keep original dedup if set; prefer fingerprint for clustering
		if f.DedupKey == "" || strings.HasPrefix(f.DedupKey, "fp_") || len(f.DedupKey) > 20 {
			f.DedupKey = v.Fingerprint
		}
	}
	// Annotate description once
	note := fmt.Sprintf("\n\n[challenge] verdict=%s impact=%s — %s", v.Verdict, v.Impact, v.Reason)
	if !strings.Contains(f.Description, "[challenge]") {
		f.Description += note
	}
	if v.Impact.Description() != "" && (f.Impact == "" || strings.HasPrefix(f.Impact, "Auto-scored") || strings.Contains(f.Impact, "Validate before")) {
		f.Impact = v.Impact.Description()
	}
}

func inferFromFinding(f model.Finding) (class, pack, param string) {
	for _, t := range f.Tags {
		switch {
		case strings.HasPrefix(t, "pack:"):
			pack = strings.TrimPrefix(t, "pack:")
		case t == "business_logic" || t == "bola" || t == "missing_auth" || t == "mass_assign" || t == "jwt" || t == "oauth" ||
			t == "error" || t == "boolean" || t == "time" || t == "oob" || t == "file" || t == "eval" ||
			t == "reflect" || t == "reflect_ctx" || t == "graphql" || t == "race" || t == "metadata" || t == "cors":
			class = t
		case strings.HasPrefix(t, "inject.") || strings.HasPrefix(t, "auth.") || strings.HasPrefix(t, "authz."):
			pack = t
		}
	}
	if class == "" {
		// from pack name
		if strings.Contains(pack, "sqli") {
			class = "boolean"
		} else if strings.Contains(pack, "xss") {
			class = "reflect_ctx"
		} else if strings.Contains(pack, "graphql") {
			class = "graphql"
		} else if strings.Contains(pack, "bola") {
			class = "bola"
		} else if strings.Contains(pack, "oauth") {
			class = "oauth"
		} else if strings.Contains(pack, "jwt") {
			class = "jwt"
		} else if strings.Contains(pack, "cmd") || strings.Contains(pack, "ssti") {
			class = "eval"
		}
	}
	// param from tags param:name
	for _, t := range f.Tags {
		if strings.HasPrefix(t, "param:") {
			param = strings.TrimPrefix(t, "param:")
		}
	}
	return class, pack, param
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if t == want {
			return true
		}
	}
	return false
}

func stripImpactTags(tags []string) []string {
	var out []string
	for _, t := range tags {
		if strings.HasPrefix(t, "impact:") || strings.HasPrefix(t, "challenge:") {
			continue
		}
		out = append(out, t)
	}
	return out
}
