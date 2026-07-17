package inject

import (
	"context"
	"fmt"
	"strings"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/oracle"
	"github.com/pratik90908/ARES/internal/payload"
)

// RunSQLi executes an adaptive SQL injection ladder on one target/param.
func RunSQLi(ctx context.Context, ex *exchange.Engine, db *database.DB, opts Options) (Result, error) {
	normalizeOpts(&opts, "sqli")
	res := Result{Pack: "inject.sqli", Target: opts.Target, Stage: opts.Stage}

	base, err := ex.Capture(ctx, opts.Method, opts.Target, opts.Body, map[string]string{}, opts.IdentityID)
	if err != nil {
		return res, fmt.Errorf("baseline: %w", err)
	}
	res.Evidence = append(res.Evidence, base.ID)

	slot, err := pickSlot(opts.Target, opts.Body, base.Headers, opts.ParamWhere, opts.ParamName, "sqli")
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
	var lastWAF bool
	timingSignal := ""

	// --- Error-based probe ---
	for _, p := range payload.List(payload.SQLi, payload.TierProbe) {
		if tried >= opts.MaxPayloads {
			break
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
			ver := oracle.ErrorBased(base, probe)
			if ver.Pass {
				res.Interesting = true
				res.Confirmed = ver.Confidence >= 0.75
				res.Class = ver.Class
				res.Reason = ver.Reason
				res.Confidence = ver.Confidence
				res.Severity = oracle.SeverityHint(ver.Class, ver.Confidence)
				res.PayloadID = p.ID
				res.Transform = v.Name
				res.Stage = "probe"
				res.Next = "confirm"
				if conf, ok := tryBooleanSlot(ctx, ex, base, slot, opts, &tried); ok {
					res.Confirmed = true
					res.Class = conf.Class
					res.Reason = conf.Reason
					res.Confidence = conf.Confidence
					res.Severity = oracle.SeverityHint(conf.Class, conf.Confidence)
					res.Stage = "confirm"
					res.Next = "done"
					res.Evidence = append(res.Evidence, conf.Evidence...)
				}
				maybeFinding(ctx, db, &res,
					fmt.Sprintf("SQL injection (%s) on %s param %s", res.Class, opts.Target, slotLabel(slot)),
					"Attacker may read or manipulate database data depending on query context. Validate with safe read-only proof.",
					fmt.Sprintf("ares pack run inject.sqli --target %q --param %s --where %s\nBaseline: %s\nPayload: %s transform=%s",
						opts.Target, res.Param, res.Where, base.ID, res.PayloadID, res.Transform),
				)
				res.Tried = tried
				res.Compact = res.buildCompact()
				return res, nil
			}
		}
	}

	// --- Boolean confirm ---
	if conf, ok := tryBooleanSlot(ctx, ex, base, slot, opts, &tried); ok {
		res.Interesting = true
		res.Confirmed = true
		res.Class = conf.Class
		res.Reason = conf.Reason
		res.Confidence = conf.Confidence
		res.Severity = oracle.SeverityHint(conf.Class, conf.Confidence)
		res.PayloadID = conf.PayloadID
		res.Stage = "confirm"
		res.Next = "done"
		res.Evidence = append(res.Evidence, conf.Evidence...)
		res.Tried = tried
		maybeFinding(ctx, db, &res,
			fmt.Sprintf("Blind SQL injection (boolean) on %s param %s", opts.Target, slotLabel(slot)),
			"Boolean-based SQL injection allows data extraction via differential responses.",
			fmt.Sprintf("ares pack run inject.sqli --target %q --param %s --where %s --stage confirm\n%s",
				opts.Target, res.Param, res.Where, strings.Join(conf.Evidence, ", ")),
		)
		res.Compact = res.buildCompact()
		return res, nil
	}

	// --- Time-based escalate ---
	if opts.AllowTime || opts.AllowEscalate || opts.Stage == "escalate" {
		for _, p := range payload.List(payload.SQLi, payload.TierEscalate) {
			if tried >= opts.MaxPayloads || !strings.Contains(strings.Join(p.Tags, ","), "time") {
				continue
			}
			variants := payload.Variants(p.Value, wafModeIf(lastWAF, wafMode))
			if len(variants) > 2 {
				variants = variants[:2]
			}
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
				signal := oracle.TimingSignal(base, probe, 2500)
				if signal.Pass {
					timingSignal = signal.Reason
					controlValue := p.Control
					for _, controlVariant := range payload.Variants(p.Control, wafModeIf(lastWAF, wafMode)) {
						if controlVariant.Name == v.Name {
							controlValue = controlVariant.Value
							break
						}
					}
					ver, seriesEvidence, added := confirmTimingSignal(ctx, ex, base, probe, slot, controlValue, v.Value, opts.IdentityID, opts.Pace, opts.MaxPayloads-tried)
					tried += added
					res.Evidence = append(res.Evidence, seriesEvidence...)
					if !ver.Pass {
						res.Interesting = true
						res.Confirmed = false
						res.Class = ver.Class
						res.Reason = ver.Reason
						res.Confidence = ver.Confidence
						res.Severity = "info"
						res.PayloadID = p.ID
						res.Transform = v.Name
						res.Stage = "escalate"
						res.Next = "confirm"
						continue
					}
					res.Interesting = true
					res.Confirmed = true
					res.Class = ver.Class
					res.Reason = ver.Reason
					res.Confidence = ver.Confidence
					res.Severity = "high"
					res.PayloadID = p.ID
					res.Transform = v.Name
					res.Stage = "escalate"
					res.Next = "done"
					res.Tried = tried
					maybeFinding(ctx, db, &res,
						fmt.Sprintf("Time-based SQL injection on %s param %s", opts.Target, slotLabel(slot)),
						"Time-based blind SQL injection enables data extraction and may impact availability.",
						fmt.Sprintf("ares pack run inject.sqli --target %q --param %s --where %s --stage escalate --allow-time\nPayload %s",
							opts.Target, res.Param, res.Where, p.ID),
					)
					res.Compact = res.buildCompact()
					return res, nil
				}
			}
		}
	}

	res.Tried = tried
	if timingSignal != "" {
		if res.Reason == "" {
			res.Reason = timingSignal + "; matched-control experiment did not reproduce"
		}
		res.Next = "confirm"
		res.Compact = res.buildCompact()
		return res, nil
	}
	res.Reason = "no SQLi oracle signal"
	res.Next = "done"
	if res.WAFBlocked {
		res.Reason = "probes blocked by WAF; try --waf full or different param"
		res.Next = "waf"
	}
	res.Compact = res.buildCompact()
	return res, nil
}
