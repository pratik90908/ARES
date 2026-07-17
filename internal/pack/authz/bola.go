// Package authz implements deep authorization packs (BOLA/IDOR/missing auth).
// Generic: no program-specific signatures.
package authz

import (
	"context"
	"fmt"
	"strings"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/identity"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/repro"
	"github.com/pratik90908/ARES/internal/validate"
)

// BOLAResult is a compact pack result for agents.
type BOLAResult struct {
	Target      string         `json:"target"`
	Interesting bool           `json:"interesting"`
	Class       string         `json:"class,omitempty"`
	Reason      string         `json:"reason"`
	ExchangeA   string         `json:"exchange_a,omitempty"`
	ExchangeB   string         `json:"exchange_b,omitempty"`
	StatusA     int            `json:"status_a"`
	StatusB     int            `json:"status_b"`
	Finding     *model.Finding `json:"finding,omitempty"`
	Compact     map[string]any `json:"compact"`
}

// BOLAOptions controls multi-method BOLA probing.
type BOLAOptions struct {
	Target, Method, Body, IdentityA, IdentityB, ObjectID string
	// AlsoTryMethods e.g. POST,PUT,PATCH,DELETE (empty = method only, or GET+POST if method empty)
	AlsoTryMethods []string
	// MethodOverride also tries X-HTTP-Method-Override
	MethodOverride bool
}

// RunBOLA executes: capture as A → mutate strip_auth or as B → diff oracle.
// If objectID is set, substitutes first path/query id slot with objectID for B.
func RunBOLA(ctx context.Context, ex *exchange.Engine, lab *identity.Lab, db *database.DB, target, method, body, identityA, identityB, objectID string) (BOLAResult, error) {
	return RunBOLAOpts(ctx, ex, lab, db, BOLAOptions{
		Target: target, Method: method, Body: body,
		IdentityA: identityA, IdentityB: identityB, ObjectID: objectID,
	})
}

// RunBOLAOpts is the full BOLA pack with multi-method probes.
func RunBOLAOpts(ctx context.Context, ex *exchange.Engine, lab *identity.Lab, db *database.DB, opts BOLAOptions) (BOLAResult, error) {
	method := opts.Method
	if method == "" {
		method = "GET"
	}
	res := BOLAResult{Target: opts.Target}
	if opts.IdentityA == "" {
		return res, fmt.Errorf("identity_a required for authz.bola")
	}
	// Dual-session hard requirement for cross-user BOLA (missing-auth allowed with A only)
	if lab != nil {
		if err := lab.RequireDualAuthz(ctx, opts.IdentityA, opts.IdentityB); err != nil {
			res.Reason = err.Error()
			res.Compact = map[string]any{
				"interesting": false, "blocked": "needs_session",
				"reason": err.Error(),
				"hint":   "bind live sessions: ares session set … && ares identity bind",
			}
			return res, fmt.Errorf("authz.bola blocked: %w", err)
		}
	}

	methods := []string{method}
	for _, m := range opts.AlsoTryMethods {
		m = strings.ToUpper(strings.TrimSpace(m))
		if m != "" && m != method {
			methods = append(methods, m)
		}
	}

	var best BOLAResult
	best.Target = opts.Target
	var lastErr error
	for _, m := range methods {
		r, err := runBOLAOnce(ctx, ex, lab, db, opts.Target, m, opts.Body, opts.IdentityA, opts.IdentityB, opts.ObjectID)
		if err != nil {
			lastErr = err
			continue
		}
		if r.Interesting {
			return r, nil
		}
		best = r
	}
	// An execution failure is not negative authorization evidence. Returning an
	// empty result here used to turn policy denials and transport failures into
	// "not reproduced", which could incorrectly reject a proven finding.
	if lastErr != nil && best.Compact == nil {
		return best, lastErr
	}
	// Method override probe on original method success
	if opts.MethodOverride && !best.Interesting {
		headers := map[string]string{"X-HTTP-Method-Override": "DELETE"}
		a, err := ex.Capture(ctx, "POST", opts.Target, opts.Body, headers, opts.IdentityA)
		if err == nil {
			b, err2 := ex.Mutate(ctx, a, []string{"strip_auth"}, "", nil)
			if err2 == nil {
				diff := exchange.DiffAuthz(a, b)
				if diff.Interesting {
					best.Interesting = true
					best.Class = diff.Class
					best.Reason = "method-override: " + diff.Reason
					best.ExchangeA, best.ExchangeB = a.ID, b.ID
					best.StatusA, best.StatusB = a.StatusCode, b.StatusCode
					best.Compact = map[string]any{"class": diff.Class, "interesting": true, "reason": best.Reason, "override": "DELETE"}
				}
			}
		}
	}
	return best, nil
}

func runBOLAOnce(ctx context.Context, ex *exchange.Engine, lab *identity.Lab, db *database.DB, target, method, body, identityA, identityB, objectID string) (BOLAResult, error) {
	res := BOLAResult{Target: target}
	a, err := ex.Capture(ctx, method, target, body, map[string]string{}, identityA)
	if err != nil {
		return res, fmt.Errorf("capture A: %w", err)
	}
	res.ExchangeA = a.ID
	res.StatusA = a.StatusCode

	if lab != nil {
		for _, slot := range a.IDSlots {
			obj := slot.Object
			if obj == "" || obj == "unknown" {
				obj = "resource"
			}
			_, _ = lab.Claim(ctx, identityA, obj, slot.Value, "bola-capture")
		}
	}

	var b exchange.Exchange
	if identityB != "" {
		repl := map[string]string{}
		if objectID != "" {
			for _, slot := range a.IDSlots {
				repl[slot.Value] = objectID
				if slot.Name != "" {
					repl[slot.Name] = objectID
				}
			}
		}
		b, err = ex.Mutate(ctx, a, nil, identityB, repl)
		if err != nil {
			return res, fmt.Errorf("capture B: %w", err)
		}
	} else {
		b, err = ex.Mutate(ctx, a, []string{"strip_auth"}, "", nil)
		if err != nil {
			return res, fmt.Errorf("unauth mutate: %w", err)
		}
	}
	res.ExchangeB = b.ID
	res.StatusB = b.StatusCode

	diff := exchange.DiffAuthz(a, b)
	res.Interesting = diff.Interesting
	res.Class = diff.Class
	res.Reason = diff.Reason
	res.Compact = map[string]any{
		"class": diff.Class, "interesting": diff.Interesting,
		"a": a.Compact(), "b": b.Compact(), "reason": diff.Reason, "method": method,
		"semantic": diff.Semantic,
	}

	if diff.Interesting && (diff.Class == "bola" || diff.Class == "missing_auth") {
		sig := validate.Signal{
			Class: diff.Class, Pack: "authz.bola",
			Tags:      []string{"authz", diff.Class, "pack:authz.bola", "confirmed"},
			Confirmed: true, Confidence: 0.85, Severity: "high",
			Target: target, Reason: diff.Reason + fmt.Sprintf(" (A=%d B=%d method=%s)", a.StatusCode, b.StatusCode, method),
			StatusA: a.StatusCode, StatusB: b.StatusCode,
		}
		pr, err := validate.Promote(ctx, db, sig,
			fmt.Sprintf("%s on %s", strings.ToUpper(diff.Class), target),
			"Cross-identity or unauthenticated access differential on a resource endpoint. Confirm sensitive data in body.",
			fmt.Sprintf("ares pack run authz.bola --target %s --method %s --identity-a %s --identity-b %s\nExchange A: %s\nExchange B: %s", target, method, identityA, identityB, a.ID, b.ID),
			[]string{a.ID, b.ID}, validate.PromoteOpts{
				Repro: &repro.Spec{
					Pack: "authz.bola", Target: target, Method: method,
					IdentityA: identityA, IdentityB: identityB, Class: diff.Class,
				},
			})
		if err == nil && pr.Finding != nil {
			res.Finding = pr.Finding
			res.Compact["promoted"] = pr.Created
			res.Compact["impact"] = pr.Decision.Impact
			res.Compact["status"] = pr.Finding.Status
		} else if err == nil {
			res.Compact["skipped"] = pr.Skipped
		}
	}
	return res, nil
}
