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

// RunCMD tests OS command injection (time + OOB ladders).
func RunCMD(ctx context.Context, ex *exchange.Engine, db *database.DB, opts Options) (Result, error) {
	normalizeOpts(&opts, "cmd")
	res := Result{Pack: "inject.cmd", Target: opts.Target, Stage: opts.Stage}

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

	oobURL := opts.OOBCallback
	oobHost := opts.OOBHost
	if oobHost == "" && oobURL != "" {
		if u, err := url.Parse(oobURL); err == nil {
			oobHost = u.Hostname()
		}
	}

	tried := 0
	timingSignal := ""
	// OOB first if available (faster confirmation than sleep)
	if oobURL != "" {
		for _, p := range payload.List(payload.CMD, payload.TierConfirm) {
			if tried >= opts.MaxPayloads {
				break
			}
			if !strings.Contains(strings.Join(p.Tags, ","), "oob") {
				continue
			}
			val := payload.SubstituteOOB(p.Value, oobURL, oobHost)
			pace(opts.Pace)
			probe, err := inject(ctx, ex, base, slot, val, opts.IdentityID)
			tried++
			if err != nil {
				continue
			}
			res.Evidence = append(res.Evidence, probe.ID)
			if opts.PollOOB != nil {
				pace(500 * time.Millisecond)
				n, err := opts.PollOOB(ctx)
				if err == nil {
					ver := oracle.OOBHit(n)
					if ver.Pass {
						res.Interesting = true
						res.Confirmed = true
						res.Class = "oob"
						res.Reason = "command injection OOB hit"
						res.Confidence = 0.95
						res.Severity = "critical"
						res.PayloadID = p.ID
						res.Stage = "confirm"
						res.Next = "done"
						res.Tried = tried
						maybeFinding(ctx, db, &res,
							fmt.Sprintf("OS command injection (OOB) on %s param %s", opts.Target, slotLabel(slot)),
							"Command injection allows remote code execution on the server.",
							fmt.Sprintf("ares pack run inject.cmd --target %q --param %s --oob %s\nPayload %s",
								opts.Target, res.Param, oobURL, p.ID),
						)
						res.Compact = res.buildCompact()
						return res, nil
					}
				}
			} else {
				res.Interesting = true
				res.Class = "oob_pending"
				res.Reason = "cmd OOB probe sent; poll collaborator"
				res.Confidence = 0.4
				res.Severity = "info"
				res.PayloadID = p.ID
				res.Next = "poll_oob"
			}
		}
	}

	// Time-based
	if opts.AllowTime || opts.AllowEscalate || opts.Stage == "escalate" {
		for _, p := range payload.List(payload.CMD, payload.TierProbe) {
			if tried >= opts.MaxPayloads {
				break
			}
			if !strings.Contains(strings.Join(p.Tags, ","), "time") {
				continue
			}
			pace(opts.Pace)
			probe, err := inject(ctx, ex, base, slot, p.Value, opts.IdentityID)
			tried++
			if err != nil {
				continue
			}
			res.Evidence = append(res.Evidence, probe.ID)
			signal := oracle.TimingSignal(base, probe, 2500)
			if signal.Pass {
				timingSignal = signal.Reason
				ver, seriesEvidence, added := confirmTimingSignal(ctx, ex, base, probe, slot, p.Control, p.Value, opts.IdentityID, opts.Pace, opts.MaxPayloads-tried)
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
					res.Stage = "probe"
					res.Next = "confirm"
					continue
				}
				res.Interesting = true
				res.Confirmed = true
				res.Class = "time"
				res.Reason = ver.Reason
				res.Confidence = ver.Confidence
				res.Severity = "critical"
				res.PayloadID = p.ID
				res.Stage = "probe"
				res.Next = "done"
				res.Tried = tried
				maybeFinding(ctx, db, &res,
					fmt.Sprintf("OS command injection (time-based) on %s param %s", opts.Target, slotLabel(slot)),
					"Time-based command injection strongly indicates RCE capability.",
					fmt.Sprintf("ares pack run inject.cmd --target %q --param %s --allow-time\nPayload %s",
						opts.Target, res.Param, p.ID),
				)
				res.Compact = res.buildCompact()
				return res, nil
			}
		}
	}

	res.Tried = tried
	if res.Class == "oob_pending" {
		res.Compact = res.buildCompact()
		return res, nil
	}
	if timingSignal != "" {
		if res.Reason == "" {
			res.Reason = timingSignal + "; matched-control experiment did not reproduce"
		}
		res.Next = "confirm"
		res.Compact = res.buildCompact()
		return res, nil
	}
	res.Reason = "no command injection signal (need --oob or --allow-time)"
	res.Next = "done"
	res.Compact = res.buildCompact()
	return res, nil
}
