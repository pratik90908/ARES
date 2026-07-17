package inject

import (
	"context"
	"fmt"
	"strings"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/oracle"
	"github.com/pratik90908/ARES/internal/param"
	"github.com/pratik90908/ARES/internal/payload"
)

// RunLFI tests path traversal / local file inclusion.
func RunLFI(ctx context.Context, ex *exchange.Engine, db *database.DB, opts Options) (Result, error) {
	normalizeOpts(&opts, "lfi")
	res := Result{Pack: "inject.lfi", Target: opts.Target, Stage: opts.Stage}

	base, err := ex.Capture(ctx, opts.Method, opts.Target, opts.Body, map[string]string{}, opts.IdentityID)
	if err != nil {
		return res, fmt.Errorf("baseline: %w", err)
	}
	res.Evidence = append(res.Evidence, base.ID)

	slot, err := pickLFISlot(opts)
	if err != nil {
		return res, err
	}
	res.Param = slot.Name
	if res.Param == "" {
		res.Param = slot.Value
	}
	res.Where = slot.Where

	tried := 0
	lastWAF := false
	wafMode := opts.WAF
	for _, tier := range stagesFor(opts.Stage, opts.AllowEscalate, false) {
		for _, p := range payload.List(payload.LFI, tier) {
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
					continue
				}
				var ver oracle.Verdict
				if p.Oracle == "php_b64" || strings.Contains(p.ID, "php_filter") {
					ver = oracle.PHPB64(probe)
				} else {
					ver = oracle.FileSignature(probe)
				}
				if ver.Pass {
					res.Interesting = true
					res.Confirmed = ver.Confidence >= 0.7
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
						fmt.Sprintf("Local file inclusion on %s param %s", opts.Target, slotLabel(slot)),
						"Path traversal/LFI may expose sensitive files and configuration secrets.",
						fmt.Sprintf("ares pack run inject.lfi --target %q --param %s --where %s\nPayload %s",
							opts.Target, res.Param, res.Where, p.ID),
					)
					res.Compact = res.buildCompact()
					return res, nil
				}
			}
		}
	}
	res.Tried = tried
	res.Reason = "no LFI file signature"
	res.Next = "done"
	res.Compact = res.buildCompact()
	return res, nil
}

func pickLFISlot(opts Options) (param.Slot, error) {
	if opts.ParamWhere != "" && opts.ParamName != "" {
		return pickSlot(opts.Target, opts.Body, nil, opts.ParamWhere, opts.ParamName, "lfi")
	}
	slots := param.Detect(opts.Target, opts.Body, nil)
	// Prefer file/path/page/doc/template param names
	best := param.Slot{}
	bestScore := -1
	for _, s := range slots {
		sc := s.Score
		n := strings.ToLower(s.Name)
		for _, k := range []string{"file", "path", "page", "doc", "document", "template", "include", "dir", "folder", "view", "lang", "locale"} {
			if n == k || strings.Contains(n, k) {
				sc += 40
			}
		}
		if sc > bestScore {
			bestScore = sc
			best = s
		}
	}
	if bestScore < 0 {
		return pickSlot(opts.Target, opts.Body, nil, opts.ParamWhere, opts.ParamName, "ssrf")
	}
	return best, nil
}
