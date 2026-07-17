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

// RunXXE posts XML payloads with external entities (file + OOB).
func RunXXE(ctx context.Context, ex *exchange.Engine, db *database.DB, opts Options) (Result, error) {
	normalizeOpts(&opts, "xxe")
	if opts.Method == "GET" {
		opts.Method = "POST"
	}
	res := Result{Pack: "inject.xxe", Target: opts.Target, Stage: opts.Stage}

	headers := map[string]string{"Content-Type": "application/xml"}
	baseBody := opts.Body
	if baseBody == "" {
		baseBody = `<foo>bar</foo>`
	}
	base, err := ex.Capture(ctx, opts.Method, opts.Target, baseBody, headers, opts.IdentityID)
	if err != nil {
		return res, fmt.Errorf("baseline: %w", err)
	}
	res.Evidence = append(res.Evidence, base.ID)

	oobURL := opts.OOBCallback
	oobHost := opts.OOBHost
	if oobHost == "" && oobURL != "" {
		if u, err := url.Parse(oobURL); err == nil {
			oobHost = u.Hostname()
		}
	}

	tried := 0
	for _, p := range payload.List(payload.XXE, "") {
		if tried >= opts.MaxPayloads {
			break
		}
		val := payload.SubstituteOOB(p.Value, oobURL, oobHost)
		if strings.Contains(val, "{{OOB") {
			continue // skip unresolved OOB payloads
		}
		pace(opts.Pace)
		body := val
		probe, err := ex.MutateWith(ctx, base, exchange.MutateOpts{
			IdentityID: opts.IdentityID,
			Body:       &body,
			Headers:    map[string]string{"Content-Type": "application/xml"},
			Method:     opts.Method,
		})
		tried++
		if err != nil {
			continue
		}
		res.Evidence = append(res.Evidence, probe.ID)

		var ver oracle.Verdict
		switch p.Oracle {
		case "file_sig":
			ver = oracle.FileSignature(probe)
		case "oob":
			if opts.PollOOB != nil {
				pace(400 * time.Millisecond)
				n, _ := opts.PollOOB(ctx)
				ver = oracle.OOBHit(n)
			} else if oobURL != "" {
				res.Interesting = true
				res.Class = "oob_pending"
				res.Reason = "XXE OOB entity probe sent; poll collaborator"
				res.Confidence = 0.4
				res.PayloadID = p.ID
				res.Next = "poll_oob"
				continue
			}
		default:
			ver = oracle.FileSignature(probe)
			if !ver.Pass {
				ver = oracle.ErrorBased(base, probe)
			}
		}
		if ver.Pass {
			res.Interesting = true
			res.Confirmed = ver.Confidence >= 0.75
			res.Class = ver.Class
			res.Reason = ver.Reason
			res.Confidence = ver.Confidence
			res.Severity = oracle.SeverityHint(ver.Class, ver.Confidence)
			if res.Severity == "high" {
				// XXE file/OOB often critical
				if ver.Class == "file" || ver.Class == "oob" {
					res.Severity = "critical"
				}
			}
			res.PayloadID = p.ID
			res.Stage = string(p.Tier)
			res.Next = "done"
			res.Tried = tried
			maybeFinding(ctx, db, &res,
				fmt.Sprintf("XML external entity (%s) on %s", res.Class, opts.Target),
				"XXE may disclose local files or trigger SSRF to internal systems.",
				fmt.Sprintf("ares pack run inject.xxe --target %q --method POST\nPayload %s", opts.Target, p.ID),
			)
			res.Compact = res.buildCompact()
			return res, nil
		}
	}

	res.Tried = tried
	if res.Class == "oob_pending" {
		res.Compact = res.buildCompact()
		return res, nil
	}
	res.Reason = "no XXE oracle signal"
	res.Next = "done"
	res.Compact = res.buildCompact()
	return res, nil
}
