// Package candidate scores observations into finding candidates.
// Rules are generic security heuristics — never program- or brand-specific.
package candidate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/operation"
)

// Scored is a candidate finding derived from a run capsule.
type Scored struct {
	Title      string
	Severity   string
	Asset      string
	Confidence float64
	Reason     string
	Tags       []string
	DedupKey   string
}

// FromCapsule extracts candidate findings from high-value observations + summary.
func FromCapsule(op, target string, c operation.Capsule) []Scored {
	var out []Scored
	seen := map[string]bool{}

	add := func(s Scored) {
		if s.DedupKey == "" {
			s.DedupKey = hashKey(s.Title, s.Asset)
		}
		if seen[s.DedupKey] {
			return
		}
		seen[s.DedupKey] = true
		out = append(out, s)
	}

	// Summary-driven rules
	if c.Summary["authz_candidate"] > 0 {
		add(Scored{
			Title:      "Authorization differential on " + target,
			Severity:   "medium",
			Asset:      target,
			Confidence: 0.8,
			Reason:     "http.compare reported interesting authz divergence",
			Tags:       []string{"authz", "differential", "auto"},
			DedupKey:   hashKey("authz-diff", target),
		})
	}
	// CORS headers are routing signals, not findings. Wildcard ACAO is normal
	// for public resources and cannot carry credentialed reads. Only the live
	// CORS validator may promote a candidate after proving a credentialed,
	// readable, successful data response.
	if c.Summary["sensitive_config"] > 0 && hasSuccessfulResponse(c.Summary) {
		add(Scored{
			Title:      "Sensitive client config keys exposed on " + target,
			Severity:   "medium",
			Asset:      target,
			Confidence: 0.8,
			Reason:     "response body referenced automation/disable captcha style keys",
			Tags:       []string{"config", "secret-ref", "auto"},
			DedupKey:   hashKey("sensitive-config", target),
		})
	}

	for _, o := range c.HighValueObservations {
		switch o.Type {
		case "secret_ref":
			add(Scored{
				Title:      "Client-side secret reference: " + truncate(o.Asset, 80),
				Severity:   "medium",
				Asset:      target,
				Confidence: o.Confidence,
				Reason:     "js.analyze found a secret-like assignment (value redacted in evidence)",
				Tags:       []string{"secret-ref", "js", "auto"},
				DedupKey:   hashKey("secret-ref", o.Asset),
			})
		case "authz_differential":
			add(Scored{
				Title:      "Authz differential: " + o.Asset,
				Severity:   "medium",
				Asset:      o.Asset,
				Confidence: o.Confidence,
				Reason:     "authenticated vs unauthenticated/other session responses diverge",
				Tags:       []string{"authz", "auto"},
				DedupKey:   hashKey("authz-diff", o.Asset),
			})
		case "config_sensitive_key":
			if !hasSuccessfulResponse(c.Summary) {
				continue
			}
			add(Scored{
				Title:      "Sensitive config material at " + o.Asset,
				Severity:   "medium",
				Asset:      o.Asset,
				Confidence: o.Confidence,
				Reason:     "response contains sensitive configuration key patterns",
				Tags:       []string{"config", "auto"},
				DedupKey:   hashKey("config-sensitive", o.Asset),
			})
		case "api_path":
			// weak signal alone — only elevate if on non-prod naming
			low := strings.ToLower(o.Asset)
			if strings.Contains(low, "admin") || strings.Contains(low, "internal") || strings.Contains(low, "debug") {
				add(Scored{
					Title:      "Sensitive API-like path: " + o.Asset,
					Severity:   "info",
					Asset:      o.Asset,
					Confidence: 0.55,
					Reason:     "crawl/js found admin/internal/debug API path",
					Tags:       []string{"api", "recon", "auto"},
					DedupKey:   hashKey("api-path", o.Asset),
				})
			}
		case "missing_security_header":
			// Intentionally ignored: CSP/XFO noise trains agents to report junk.
			// Prefer authz differentials and sensitive config.
		case "cors_acao":
			// Retained as an observation so the planner can call live.cors.
			// Never promote a raw header value directly.
		}
	}

	// Operation-specific: js.analyze with many secret_refs
	if op == "js.analyze" && c.Summary["kind_secret_ref"] > 0 {
		add(Scored{
			Title:      fmt.Sprintf("JS secret references on %s (%d)", target, c.Summary["kind_secret_ref"]),
			Severity:   "low",
			Asset:      target,
			Confidence: 0.6,
			Reason:     "one or more secret_ref observations from javascript analysis",
			Tags:       []string{"js", "secret-ref", "auto"},
			DedupKey:   hashKey("js-secrets", target),
		})
	}

	return out
}

func hasSuccessfulResponse(summary map[string]int) bool {
	for code := 200; code < 300; code++ {
		if summary[fmt.Sprintf("status_%d", code)] > 0 {
			return true
		}
	}
	return false
}

// ToFinding converts a scored candidate into a model.Finding.
func ToFinding(s Scored, evidenceIDs []string) model.Finding {
	now := time.Now().UTC()
	idSum := sha256.Sum256([]byte(s.DedupKey))
	return model.Finding{
		ID:           "find_" + hex.EncodeToString(idSum[:8]),
		Title:        s.Title,
		Severity:     s.Severity,
		Status:       "candidate",
		Asset:        s.Asset,
		Description:  s.Reason,
		Impact:       "Auto-scored candidate from ARES observations. Validate before reporting.",
		Reproduction: "Reproduce using the linked evidence and re-run the originating operation.",
		EvidenceIDs:  evidenceIDs,
		Tags:         s.Tags,
		Confidence:   s.Confidence,
		DedupKey:     s.DedupKey,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
}

func looksAuthSurface(target string) bool {
	low := strings.ToLower(target)
	for _, k := range []string{"auth", "login", "sso", "oauth", "account", "signin", "idp"} {
		if strings.Contains(low, k) {
			return true
		}
	}
	return false
}

func hashKey(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "|")))
	return hex.EncodeToString(sum[:16])
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
