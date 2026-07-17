package inject

import (
	"context"
	"fmt"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/oracle"
	"github.com/pratik90908/ARES/internal/payload"
)

// RunXSS executes reflection + context-aware XSS ladder.
func RunXSS(ctx context.Context, ex *exchange.Engine, db *database.DB, opts Options) (Result, error) {
	normalizeOpts(&opts, "xss")
	res := Result{Pack: "inject.xss", Target: opts.Target, Stage: opts.Stage}

	base, err := ex.Capture(ctx, opts.Method, opts.Target, opts.Body, map[string]string{}, opts.IdentityID)
	if err != nil {
		return res, fmt.Errorf("baseline: %w", err)
	}
	res.Evidence = append(res.Evidence, base.ID)

	slot, err := pickSlot(opts.Target, opts.Body, base.Headers, opts.ParamWhere, opts.ParamName, "xss")
	if err != nil {
		return res, err
	}
	res.Param = slot.Name
	if res.Param == "" {
		res.Param = slot.Value
	}
	res.Where = slot.Where

	tried := 0
	wafMode := opts.WAF
	lastWAF := false
	reflected := false
	canary := ""

	tiers := stagesFor(opts.Stage, opts.AllowEscalate, false)
	for _, tier := range tiers {
		for _, p := range payload.List(payload.XSS, tier) {
			if tried >= opts.MaxPayloads {
				break
			}
			expect := p.Expect
			if expect == "" {
				expect = "aresCanaryXSS7"
			}
			variants := payload.Variants(p.Value, wafModeIf(lastWAF, wafMode))
			for _, v := range variants {
				if tried >= opts.MaxPayloads {
					break
				}
				pace(opts.Pace)
				probe, err := inject(ctx, ex, base, slot, v.Value, opts.IdentityID)
				tried++
				if err != nil {
					continue
				}
				res.Evidence = append(res.Evidence, probe.ID)
				if payload.LooksBlocked(probe.StatusCode, probe.BodyPreview) {
					lastWAF = true
					res.WAFBlocked = true
					if wafMode == payload.WAFAuto {
						wafMode = payload.WAFFull
					}
					continue
				}
				// Redirect bodies commonly echo the destination and error pages
				// commonly echo the request. Neither is an executable HTML sink;
				// require a successful response before applying reflection oracles.
				if probe.StatusCode < 200 || probe.StatusCode >= 300 {
					continue
				}

				var ver oracle.Verdict
				if p.Oracle == "reflect_ctx" || tier == payload.TierConfirm || tier == payload.TierEscalate {
					ver = oracle.ReflectionContext(probe, expect, v.Value)
				} else {
					ver = oracle.Reflection(probe, expect)
				}
				if !ver.Pass {
					continue
				}
				reflected = true
				canary = expect
				res.Interesting = true
				res.Class = ver.Class
				res.Reason = ver.Reason
				res.Confidence = ver.Confidence
				res.Severity = oracle.SeverityHint(ver.Class, ver.Confidence)
				res.PayloadID = p.ID
				res.Transform = v.Name
				res.Stage = string(tier)
				// confirmed only when context breakout / event handler / script
				if ver.Class == "reflect_ctx" && ver.Confidence >= 0.85 {
					res.Confirmed = true
					res.Next = "done"
					maybeFinding(ctx, db, &res,
						fmt.Sprintf("Reflected XSS candidate on %s param %s", opts.Target, slotLabel(slot)),
						"Unescaped reflection may allow script execution in victim browsers. Confirm in a browser with a harmless canary.",
						fmt.Sprintf("ares pack run inject.xss --target %q --param %s --where %s\nPayload %s canary=%s transform=%s",
							opts.Target, res.Param, res.Where, p.ID, canary, v.Name),
					)
					res.Tried = tried
					res.Compact = res.buildCompact()
					return res, nil
				}
				// plain reflection — keep probing for context breakout
				res.Next = "confirm"
			}
		}
	}

	res.Tried = tried
	if reflected && !res.Confirmed {
		res.Reason = "input reflected but no high-confidence breakout; manual context review"
		res.Severity = "low"
		res.Next = "done"
		// still record low candidate for agent follow-up
		maybeFinding(ctx, db, &res,
			fmt.Sprintf("Reflected input on %s param %s", opts.Target, slotLabel(slot)),
			"Parameter is reflected. May be XSS if context allows breakout; verify encoding.",
			fmt.Sprintf("ares pack run inject.xss --target %q --param %s --where %s --stage confirm",
				opts.Target, res.Param, res.Where),
		)
	} else if !res.Interesting {
		res.Reason = "no XSS reflection signal"
		res.Next = "done"
		if res.WAFBlocked {
			res.Reason = "probes blocked by WAF; try --waf full"
			res.Next = "waf"
		}
	}
	res.Compact = res.buildCompact()
	return res, nil
}
