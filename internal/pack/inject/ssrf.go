package inject

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/oracle"
	"github.com/pratik90908/ARES/internal/payload"
)

// RunSSRF executes SSRF ladder: OOB → file signatures → metadata (escalate).
func RunSSRF(ctx context.Context, ex *exchange.Engine, db *database.DB, opts Options) (Result, error) {
	normalizeOpts(&opts, "ssrf")
	res := Result{Pack: "inject.ssrf", Target: opts.Target, Stage: opts.Stage}

	base, err := ex.Capture(ctx, opts.Method, opts.Target, opts.Body, map[string]string{}, opts.IdentityID)
	if err != nil {
		return res, fmt.Errorf("baseline: %w", err)
	}
	res.Evidence = append(res.Evidence, base.ID)

	slot, err := pickSlot(opts.Target, opts.Body, base.Headers, opts.ParamWhere, opts.ParamName, "ssrf")
	if err != nil {
		return res, err
	}
	res.Param = slot.Name
	if res.Param == "" {
		res.Param = slot.Value
	}
	res.Where = slot.Where

	oobURL := opts.OOBCallback
	oobHost := opts.OOBHost
	if oobHost == "" && oobURL != "" {
		if u, err := url.Parse(oobURL); err == nil {
			oobHost = u.Hostname()
		}
	}

	tried := 0
	wafMode := opts.WAF
	lastWAF := false

	tiers := stagesFor(opts.Stage, opts.AllowEscalate, false)
	for _, tier := range tiers {
		// skip metadata/file escalate unless allowed
		if tier == payload.TierEscalate && !opts.AllowEscalate && opts.Stage != "escalate" {
			continue
		}
		for _, p := range payload.List(payload.SSRF, tier) {
			if tried >= opts.MaxPayloads {
				break
			}
			// OOB payloads need callback
			val := payload.SubstituteOOB(p.Value, oobURL, oobHost)
			if strings.Contains(val, "{{OOB") {
				// unresolved placeholder — skip OOB-dependent payload
				if oobURL == "" {
					continue
				}
			}
			// metadata only on escalate or allow
			if strings.Contains(strings.Join(p.Tags, ","), "metadata") && !opts.AllowEscalate && opts.Stage != "escalate" && opts.Stage != "confirm" {
				continue
			}

			variants := payload.Variants(val, wafModeIf(lastWAF, wafMode))
			if len(variants) > 3 {
				variants = variants[:3]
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
				if payload.LooksBlocked(probe.StatusCode, probe.BodyPreview) {
					lastWAF = true
					res.WAFBlocked = true
					continue
				}

				// Oracle by payload type
				var ver oracle.Verdict
				switch {
				case p.Oracle == "oob" || strings.Contains(strings.Join(p.Tags, ","), "oob"):
					// wait briefly then poll
					if opts.PollOOB != nil {
						pace(400 * time.Millisecond)
						n, err := opts.PollOOB(ctx)
						if err == nil {
							ver = oracle.OOBHit(n)
						}
					} else {
						// without poller, cannot confirm OOB — soft signal if response differs weirdly
						ver = oracle.Verdict{Pass: false, Class: "noise", Reason: "OOB configured but no poller; record probe only", Confidence: 0.2}
						if oobURL != "" {
							res.Next = "poll_oob"
							res.Reason = "SSRF OOB probe sent; poll collaborator for hits"
							res.PayloadID = p.ID
							res.Interesting = true // weak: probe delivered
							res.Confidence = 0.4
							res.Class = "oob_pending"
							res.Severity = "info"
						}
					}
				case p.Oracle == "file_sig":
					ver = oracle.FileSignatureVs(probe, base, v.Value)
				case p.Oracle == "metadata":
					ver = oracle.MetadataVs(probe, base, v.Value)
				default:
					ver = oracle.FileSignatureVs(probe, base, v.Value)
					if !ver.Pass {
						ver = oracle.MetadataVs(probe, base, v.Value)
					}
				}

				if ver.Pass {
					res.Interesting = true
					res.Confirmed = ver.Confidence >= 0.8
					res.Class = ver.Class
					res.Reason = ver.Reason
					res.Confidence = ver.Confidence
					res.Severity = oracle.SeverityHint(ver.Class, ver.Confidence)
					res.PayloadID = p.ID
					res.Transform = v.Name
					res.Stage = string(tier)
					res.Next = "done"
					res.Tried = tried
					maybeFinding(ctx, db, &res,
						fmt.Sprintf("SSRF (%s) on %s param %s", res.Class, opts.Target, slotLabel(slot)),
						"Server-side request forgery may expose internal services, cloud metadata, or local files.",
						fmt.Sprintf("ares pack run inject.ssrf --target %q --param %s --where %s --oob %s\nPayload %s",
							opts.Target, res.Param, res.Where, oobURL, p.ID),
					)
					res.Compact = res.buildCompact()
					return res, nil
				}
			}
		}
	}

	res.Tried = tried
	if res.Class == "oob_pending" {
		res.Compact = res.buildCompact()
		return res, nil
	}
	res.Reason = "no SSRF oracle signal"
	res.Next = "done"
	if oobURL == "" {
		res.Reason = "no SSRF signal (provide --oob for blind SSRF via collaborator)"
	}
	if res.WAFBlocked {
		res.Reason = "probes blocked by WAF; try --waf full"
		res.Next = "waf"
	}
	res.Compact = res.buildCompact()
	return res, nil
}
