// Package conductor runs the hunt loop: next hyp → pack → challenge → complete.
// Models call `ares hunt tick` once; ARES owns micro-steps.
package conductor

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/guard"
	"github.com/pratik90908/ARES/internal/hunt"
	"github.com/pratik90908/ARES/internal/identity"
	"github.com/pratik90908/ARES/internal/memory"
	"github.com/pratik90908/ARES/internal/pack/auth"
	"github.com/pratik90908/ARES/internal/pack/authz"
	"github.com/pratik90908/ARES/internal/pack/inject"
	"github.com/pratik90908/ARES/internal/payload"
	"github.com/pratik90908/ARES/internal/validate"
)

// Deps wires hunt subsystems for one tick.
type Deps struct {
	Hunt        *hunt.Engine
	Ex          *exchange.Engine
	Lab         *identity.Lab
	DB          *database.DB
	Mem         *memory.Store
	OOBPoll     func(ctx context.Context, id string) (int, error)
	OOBCallback func(id string) string
}

// TickResult is one compact capsule for agents.
type TickResult struct {
	OK            bool           `json:"ok"`
	Hypothesis    map[string]any `json:"hypothesis,omitempty"`
	Pack          string         `json:"pack,omitempty"`
	Result        map[string]any `json:"result,omitempty"`
	FindingID     string         `json:"finding_id,omitempty"`
	FindingStatus string         `json:"finding_status,omitempty"`
	Promoted      bool           `json:"promoted,omitempty"`
	Skipped       string         `json:"skipped,omitempty"`
	BlockedOn     string         `json:"blocked_on,omitempty"` // needs_session|needs_oob|empty
	HypStatus     string         `json:"hyp_status,omitempty"`
	Reason        string         `json:"reason,omitempty"`
	NextHint      string         `json:"next_hint,omitempty"`
	ElapsedMs     int            `json:"elapsed_ms"`
}

// Tick pops the next hypothesis, runs its pack, challenges any finding, completes the hyp.
func Tick(ctx context.Context, d Deps) (TickResult, error) {
	start := time.Now()
	tr := TickResult{OK: true}
	if d.Hunt == nil || d.Ex == nil || d.DB == nil {
		return tr, fmt.Errorf("conductor requires hunt, exchange, db")
	}
	hyp, err := d.Hunt.Next(ctx)
	if err != nil {
		tr.OK = false
		tr.Reason = err.Error()
		tr.BlockedOn = "empty"
		tr.NextHint = "ares hunt seed --from inject --target URL  or  --from graph --identity-a A --identity-b B"
		tr.ElapsedMs = int(time.Since(start).Milliseconds())
		return tr, nil // not a hard error — empty queue is normal
	}
	tr.Hypothesis = hyp.Compact()
	action := hyp.NextAction
	if action == nil {
		action = map[string]any{}
	}
	pack, _ := action["pack"].(string)
	if pack == "" {
		pack = hyp.Class
	}
	tr.Pack = pack
	target, _ := action["target"].(string)
	if target == "" {
		target = hyp.Target
	}
	param, _ := action["param"].(string)
	where, _ := action["where"].(string)
	method, _ := action["method"].(string)
	body, _ := action["body"].(string)
	stage, _ := action["stage"].(string)
	allowEsc := false
	if v, ok := action["allow_escalate"].(bool); ok {
		allowEsc = v
	}
	// Critical packs always get escalate path when tier says so
	if tier, _ := action["severity_tier"].(string); tier == "critical" || tier == "high" {
		allowEsc = true
	}
	idA := hyp.IdentityA
	idB := hyp.IdentityB
	if v, ok := action["identity_a"].(string); ok && v != "" {
		idA = v
	}
	if v, ok := action["identity_b"].(string); ok && v != "" {
		idB = v
	}

	// optional client_id for ROPC
	clientID, _ := action["client_id"].(string)
	maxPayloads := 0
	if v, ok := action["max_payloads"].(float64); ok {
		maxPayloads = int(v)
	}
	compact, findingID, findingStatus, promoted, skipped, blocked, runErr := runPack(ctx, d, pack, target, method, body, param, where, idA, idB, stage, allowEsc, clientID, maxPayloads)
	tr.Result = compact
	tr.FindingID = findingID
	tr.FindingStatus = findingStatus
	tr.Promoted = promoted
	tr.Skipped = skipped
	tr.BlockedOn = blocked

	// Auto-memory intel (not findings)
	if d.Mem != nil {
		_ = noteMemory(d.Mem, pack, target, compact, blocked, skipped)
	}

	// Challenge finding if created
	if findingID != "" && d.DB != nil {
		if f, err := d.DB.GetFinding(ctx, findingID); err == nil {
			v := validate.ChallengeFinding(f)
			validate.ApplyChallenge(&f, v)
			f.UpdatedAt = time.Now().UTC()
			_ = d.DB.UpsertFinding(ctx, f)
			tr.FindingStatus = f.Status
			if v.Verdict == "reject" {
				tr.Skipped = "challenge_reject"
			}
		}
	}

	// Learn from pack results (401 → stop unauth inject spam)
	if d.Mem != nil && compact != nil {
		if st, ok := compact["status"].(int); ok && st == 401 {
			hunt.RememberUnauth401(d.Mem, target)
		}
		if st, ok := compact["status_code"].(int); ok && st == 401 {
			hunt.RememberUnauth401(d.Mem, target)
		}
	}

	// Complete hypothesis — blocked stays blocked (not rejected) so sessions can requeue
	hypStatus := "done"
	if blocked == "needs_session" || blocked == "needs_oob" {
		hypStatus = "blocked"
		tr.Reason = blocked
		tr.NextHint = blockedHint(blocked)
	} else if runErr != nil && blocked == "" {
		hypStatus = "rejected"
		tr.Reason = runErr.Error()
		tr.OK = false
	}
	_ = d.Hunt.Complete(ctx, hyp.ID, hypStatus, nil)
	tr.HypStatus = hypStatus
	if tr.NextHint == "" {
		if tr.Promoted {
			tr.NextHint = "ares finding retest " + findingID + "  # until proof.proven; then approve if needs_human"
		} else if tr.Skipped != "" {
			tr.NextHint = "ares hunt tick  # continue; skipped=" + tr.Skipped
		} else {
			tr.NextHint = "ares hunt tick"
		}
	}
	tr.ElapsedMs = int(time.Since(start).Milliseconds())
	return tr, nil
}

func runPack(ctx context.Context, d Deps, pack, target, method, body, param, where, idA, idB, stage string, allowEsc bool, clientID string, requestedMax int) (compact map[string]any, findingID, findingStatus string, promoted bool, skipped, blocked string, err error) {
	ctx = guard.WithPack(ctx, pack)
	if target == "" {
		return map[string]any{"error": "no target"}, "", "", false, "no_target", "", fmt.Errorf("no target")
	}
	if method == "" {
		method = "GET"
	}
	// High-criticality inject: more payloads + escalate/time when allowed by hyp
	maxP := 12
	if strings.HasPrefix(pack, "inject.cmd") || strings.HasPrefix(pack, "inject.ssti") || strings.HasPrefix(pack, "inject.sqli") {
		maxP = 16
	}
	if requestedMax > 0 && requestedMax < maxP {
		maxP = requestedMax
	}
	opts := inject.Options{
		Target: target, Method: method, Body: body,
		ParamName: param, ParamWhere: where,
		IdentityID: idA, Stage: stage, MaxPayloads: maxP,
		WAF: payload.WAFAuto, Pace: 40 * time.Millisecond,
		AllowEscalate: allowEsc,
		// time-based only when escalate requested (still not default flood)
		AllowTime: allowEsc && (pack == "inject.sqli" || pack == "inject.cmd"),
	}

	switch pack {
	case "authz.bola":
		res, e := authz.RunBOLAOpts(ctx, d.Ex, d.Lab, d.DB, authz.BOLAOptions{
			Target: target, Method: method, Body: body,
			IdentityA: idA, IdentityB: idB,
		})
		err = e
		if e != nil && strings.Contains(e.Error(), "blocked") {
			blocked = "needs_session"
		}
		compact = res.Compact
		if compact == nil {
			compact = map[string]any{"interesting": res.Interesting, "class": res.Class, "reason": res.Reason}
		}
		if res.Finding != nil {
			findingID, findingStatus = res.Finding.ID, res.Finding.Status
			promoted = true
		}
		if b, _ := compact["blocked"].(string); b != "" {
			blocked = b
		}
		if s, _ := compact["skipped"].(string); s != "" {
			skipped = s
		}
		return
	case "authz.mass_assign":
		if method == "GET" {
			method = "POST"
		}
		res, e := authz.RunMassAssign(ctx, d.Ex, d.Lab, d.DB, target, method, body, idA)
		err = e
		compact = res.Compact
		if res.Finding != nil {
			findingID, findingStatus = res.Finding.ID, res.Finding.Status
			promoted = true
		}
		return
	case "auth.jwt":
		// token from extra not available — skip lightly
		res, e := auth.RunJWT(ctx, d.Ex, d.DB, target, method, "", idA)
		err = e
		compact = res.Compact
		if res.Finding != nil {
			findingID, findingStatus = res.Finding.ID, res.Finding.Status
			promoted = true
		}
		return
	case "auth.oauth":
		res, e := auth.RunOAuth(ctx, d.Ex, d.DB, target, method, idA)
		err = e
		compact = res.Compact
		if res.Finding != nil {
			findingID, findingStatus = res.Finding.ID, res.Finding.Status
			promoted = true
		}
		return
	case "auth.ropc", "auth.oidc":
		res, e := auth.RunROPC(ctx, d.Ex, d.DB, target, clientID, "", "")
		err = e
		compact = res.Compact
		if res.Finding != nil {
			findingID, findingStatus = res.Finding.ID, res.Finding.Status
			promoted = true
		}
		return
	case "inject.sqli":
		res, e := inject.RunSQLi(ctx, d.Ex, d.DB, opts)
		return injectOut(res, e)
	case "inject.xss":
		res, e := inject.RunXSS(ctx, d.Ex, d.DB, opts)
		return injectOut(res, e)
	case "inject.ssrf":
		res, e := inject.RunSSRF(ctx, d.Ex, d.DB, opts)
		if e == nil && res.Class == "oob_pending" {
			blocked = "needs_oob"
		}
		return injectOut(res, e)
	case "inject.ssti":
		res, e := inject.RunSSTI(ctx, d.Ex, d.DB, opts)
		return injectOut(res, e)
	case "inject.lfi":
		res, e := inject.RunLFI(ctx, d.Ex, d.DB, opts)
		return injectOut(res, e)
	case "inject.cmd":
		res, e := inject.RunCMD(ctx, d.Ex, d.DB, opts)
		if e == nil && res.Class == "oob_pending" {
			blocked = "needs_oob"
		}
		return injectOut(res, e)
	case "inject.xxe":
		res, e := inject.RunXXE(ctx, d.Ex, d.DB, opts)
		return injectOut(res, e)
	case "inject.race":
		res, e := inject.RunRace(ctx, d.Ex, d.DB, opts)
		return injectOut(res, e)
	case "inject.graphql":
		res, e := inject.RunGraphQL(ctx, d.Ex, d.DB, opts)
		// graphql is recon — never promoted
		c, id, st, prom, skip, _, e2 := injectOut(res, e)
		if skip == "" {
			skip = "recon_not_reportable"
		}
		return c, id, st, prom, skip, "", e2
	case "live.redirect", "prove.redirect":
		paramName := param
		if paramName == "" {
			paramName = "returnUri"
		}
		dec, fr, e := validate.LiveRedirect(ctx, d.Ex, target, paramName, idA)
		err = e
		compact = validate.CompactLive(dec, map[string]any{"follow": fr})
		if dec.AllowCandidate {
			// promote via validate
			pr, _ := validate.Promote(ctx, d.DB, validate.Signal{
				Class: "oauth", Pack: "live.redirect", Tags: []string{"redirect"},
				Confirmed: fr.External, Confidence: 0.85, Severity: "medium",
				Target: target, Param: paramName, Reason: dec.Reason,
				ExternalAccepted: true, FormReflectsEvil: true, Location: firstExtLoc(fr),
			}, fmt.Sprintf("Open redirect via %s on %s", paramName, target),
				"External redirect chain observed", "ares hunt tick / live.redirect",
				nil, validate.PromoteOpts{})
			if pr.Finding != nil {
				findingID, findingStatus = pr.Finding.ID, pr.Finding.Status
				promoted = pr.Created
			}
			skipped = pr.Skipped
		} else {
			skipped = dec.Reason
		}
		return
	case "live.cors":
		dec := validate.LiveCORS(ctx, d.Ex, target, "")
		compact = validate.CompactLive(dec, nil)
		if !dec.AllowCandidate {
			skipped = dec.Reason
		} else {
			pr, _ := validate.Promote(ctx, d.DB, validate.Signal{
				Class: "cors", Pack: "live.cors", Tags: []string{"cors"},
				Confirmed: true, Confidence: 0.85, Severity: "medium", Target: target,
				PreflightACAO: "https://evil.ares-prove.example", PreflightACAC: true,
				ResponseACAO: "https://evil.ares-prove.example", ResponseACAC: true, BodySensitive: true,
				Reason: dec.Reason,
			}, "CORS misconfiguration on "+target, dec.Reason, "ares live cors", dec.EvidenceIDs, validate.PromoteOpts{})
			if pr.Finding != nil {
				findingID, findingStatus = pr.Finding.ID, pr.Finding.Status
				promoted = pr.Created
			}
			skipped = pr.Skipped
		}
		return
	default:
		compact = map[string]any{"error": "unknown pack", "pack": pack}
		err = fmt.Errorf("unknown pack %q", pack)
		return
	}
}

func injectOut(res inject.Result, e error) (map[string]any, string, string, bool, string, string, error) {
	c := res.Compact
	if c == nil {
		c = map[string]any{
			"pack": res.Pack, "interesting": res.Interesting, "confirmed": res.Confirmed,
			"class": res.Class, "reason": res.Reason, "promoted": res.Promoted, "skipped": res.Skipped,
			"impact": res.Impact, "tried": res.Tried,
		}
	}
	var fid, st string
	prom := res.Promoted
	if res.Finding != nil {
		fid, st = res.Finding.ID, res.Finding.Status
		prom = true
	}
	return c, fid, st, prom, res.Skipped, "", e
}

func firstExtLoc(fr exchange.FollowResult) string {
	for _, h := range fr.Hops {
		if h.External && h.Location != "" {
			return h.Location
		}
	}
	return ""
}

func noteMemory(m *memory.Store, pack, target string, compact map[string]any, blocked, skipped string) error {
	if blocked != "" {
		_, _ = m.Put("note", "blocked_"+pack, blocked, target)
	}
	if skipped != "" && skipped != "duplicate_fingerprint" {
		_, _ = m.Put("note", "skip_"+pack, skipped, target)
	}
	if compact == nil {
		return nil
	}
	if w, _ := compact["waf"].(bool); w {
		_, _ = m.Put("waf", "edge", "blocked_inject_probe", target)
	}
	if c, _ := compact["class"].(string); c != "" {
		_, _ = m.Put("note", "last_class_"+pack, c, target)
	}
	return nil
}

func blockedHint(b string) string {
	switch b {
	case "needs_session":
		return "ares identity bootstrap --role user --label a --cookie '…' && ares identity bootstrap --role user --label b --cookie '…' && ares hunt requeue --session"
	case "needs_oob":
		return "ares oob serve && ares oob create --base URL; re-run inject.ssrf/cmd with --oob-id; ares hunt requeue"
	default:
		return "ares status"
	}
}
