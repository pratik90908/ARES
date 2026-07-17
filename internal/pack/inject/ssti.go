package inject

import (
	"context"
	"fmt"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/oracle"
	"github.com/pratik90908/ARES/internal/payload"
)

// RunSSTI probes template injection via math evaluation oracles.
func RunSSTI(ctx context.Context, ex *exchange.Engine, db *database.DB, opts Options) (Result, error) {
	normalizeOpts(&opts, "ssti")
	res := Result{Pack: "inject.ssti", Target: opts.Target, Stage: opts.Stage}

	base, err := ex.Capture(ctx, opts.Method, opts.Target, opts.Body, map[string]string{}, opts.IdentityID)
	if err != nil {
		return res, fmt.Errorf("baseline: %w", err)
	}
	res.Evidence = append(res.Evidence, base.ID)

	slot, err := pickSlot(opts.Target, opts.Body, base.Headers, opts.ParamWhere, opts.ParamName, "ssti")
	if err != nil {
		// fall back to xss-ish params (q, name, template)
		slot, err = pickSlot(opts.Target, opts.Body, base.Headers, opts.ParamWhere, opts.ParamName, "xss")
		if err != nil {
			return res, err
		}
	}
	res.Param = slot.Name
	if res.Param == "" {
		res.Param = slot.Value
	}
	res.Where = slot.Where

	tried := 0
	for _, tier := range stagesFor(opts.Stage, opts.AllowEscalate, false) {
		for _, p := range payload.List(payload.SSTI, tier) {
			if tried >= opts.MaxPayloads {
				break
			}
			variants := payload.Variants(p.Value, wafModeIf(false, opts.WAF))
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
				expect := p.Expect
				if expect == "" {
					expect = "49"
				}
				ver := oracle.Eval(base, probe, expect)
				if ver.Pass {
					res.Interesting = true
					res.Confirmed = true
					res.Class = ver.Class
					res.Reason = ver.Reason
					res.Confidence = ver.Confidence
					res.Severity = "high"
					res.PayloadID = p.ID
					res.Transform = v.Name
					res.Stage = string(tier)
					res.Next = "done"
					res.Tried = tried
					maybeFinding(ctx, db, &res,
						fmt.Sprintf("Server-side template injection on %s param %s", opts.Target, slotLabel(slot)),
						"SSTI can lead to remote code execution depending on the template engine.",
						fmt.Sprintf("ares pack run inject.ssti --target %q --param %s --where %s\nPayload %s",
							opts.Target, res.Param, res.Where, p.ID),
					)
					res.Compact = res.buildCompact()
					return res, nil
				}
			}
		}
	}
	res.Tried = tried
	res.Reason = "no SSTI evaluation signal"
	res.Next = "done"
	res.Compact = res.buildCompact()
	return res, nil
}
