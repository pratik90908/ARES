package validate

import (
	"context"
	"fmt"
	"strings"

	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/impact"
)

// LiveCORS probes OPTIONS preflight + POST data response for real CORS impact.
func LiveCORS(ctx context.Context, ex *exchange.Engine, target, evilOrigin string) Decision {
	if evilOrigin == "" {
		evilOrigin = "https://evil.ares-prove.example"
	}
	sig := Signal{
		Class: "cors", Pack: "live.cors", Tags: []string{"cors"},
		Confirmed: true, Confidence: 0.85, Target: target,
	}
	// Preflight
	pre, err := ex.Capture(ctx, "OPTIONS", target, "", map[string]string{
		"Origin":                         evilOrigin,
		"Access-Control-Request-Method":  "POST",
		"Access-Control-Request-Headers": "content-type",
	}, "")
	if err == nil {
		sig.PreflightACAO = pre.Header("Access-Control-Allow-Origin")
		sig.PreflightACAC = strings.EqualFold(pre.Header("Access-Control-Allow-Credentials"), "true")
	}
	// Data response
	post, err := ex.Capture(ctx, "POST", target, `{"query":"{ __typename }"}`, map[string]string{
		"Origin":       evilOrigin,
		"Content-Type": "application/json",
	}, "")
	if err == nil {
		sig.ResponseACAO = post.Header("Access-Control-Allow-Origin")
		sig.ResponseACAC = strings.EqualFold(post.Header("Access-Control-Allow-Credentials"), "true")
		sig.Probe = &post
		sig.BodySensitive = corsResponseLooksMeaningful(post)
	}
	// Reflect check
	if sig.ResponseACAO == evilOrigin || sig.ResponseACAO == "*" {
		// ok
	} else if sig.ResponseACAO == "" && sig.PreflightACAO != "" {
		// preflight only — Evaluate will fail
	}
	dec := Evaluate(sig)
	if pre.ID != "" {
		dec.EvidenceIDs = append(dec.EvidenceIDs, pre.ID)
	}
	if post.ID != "" {
		dec.EvidenceIDs = append(dec.EvidenceIDs, post.ID)
	}
	return dec
}

func corsResponseLooksMeaningful(ex exchange.Exchange) bool {
	if ex.StatusCode < 200 || ex.StatusCode >= 300 || ex.BodyLen == 0 {
		return false
	}
	low := strings.ToLower(ex.BodyPreview)
	for _, marker := range []string{"bad request", "unauthorized", "forbidden", `"error"`, `"errors"`, `"debug_id"`} {
		if strings.Contains(low, marker) {
			return false
		}
	}
	if strings.Contains(low, "__typename") && !strings.Contains(low, `"email"`) && !strings.Contains(low, `"account"`) && !strings.Contains(low, `"user"`) {
		return false
	}
	return true
}

// LiveRedirect proves external Location chain for a redirect param.
func LiveRedirect(ctx context.Context, ex *exchange.Engine, target, param, identityID string) (Decision, exchange.FollowResult, error) {
	fr, err := ex.FollowAndProveRedirect(ctx, target, param, "", identityID)
	sig := Signal{
		Class: "oauth", Pack: "live.redirect", Tags: []string{"redirect", "oauth"},
		Confirmed: fr.External, Confidence: 0.7, Target: target, Param: param,
		ExternalAccepted: true, FormReflectsEvil: strings.Contains(fr.Reason, "reflected"),
	}
	if fr.External {
		sig.Confirmed = true
		sig.Confidence = 0.9
		if len(fr.Hops) > 0 {
			sig.Location = fr.Hops[len(fr.Hops)-1].Location
			for _, h := range fr.Hops {
				if h.External {
					sig.Location = h.Location
					break
				}
			}
		}
	}
	dec := Evaluate(sig)
	if fr.External {
		dec.AllowCandidate = true
		dec.Impact = impact.Phishing
		dec.Severity = "medium"
		dec.Reason = "live redirect chain left origin host: " + fr.Reason
	} else if strings.Contains(fr.Reason, "reflected") {
		dec.AllowCandidate = true
		dec.Impact = impact.Phishing
		dec.Severity = "medium"
		dec.Reason = "external URL reflected; Location exit not observed — needs_human"
	} else {
		dec.AllowCandidate = false
		dec.Impact = impact.None
		dec.Reason = "no external redirect: " + fr.Reason
	}
	return dec, fr, err
}

// CompactLive is agent-facing summary.
func CompactLive(d Decision, extra map[string]any) map[string]any {
	m := map[string]any{
		"allow": d.AllowCandidate, "impact": d.Impact, "severity": d.Severity,
		"reason": d.Reason, "fingerprint": d.Fingerprint,
	}
	if len(d.EvidenceIDs) > 0 {
		m["evidence_ids"] = d.EvidenceIDs
	}
	for k, v := range extra {
		m[k] = v
	}
	var failed []string
	for _, g := range d.Gates {
		if !g.Pass {
			failed = append(failed, g.Name)
		}
	}
	if len(failed) > 0 {
		m["gates_failed"] = failed
	}
	return m
}

// ExplainCORS returns human reason from decision.
func ExplainCORS(d Decision) string {
	if d.AllowCandidate {
		return fmt.Sprintf("CORS impact plausible: %s", d.Reason)
	}
	return fmt.Sprintf("CORS not exploitable for data theft: %s", d.Reason)
}
