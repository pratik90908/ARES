package conductor

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/identity"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/pack/auth"
	"github.com/pratik90908/ARES/internal/pack/authz"
	"github.com/pratik90908/ARES/internal/pack/inject"
	"github.com/pratik90908/ARES/internal/payload"
	"github.com/pratik90908/ARES/internal/repro"
	"github.com/pratik90908/ARES/internal/validate"
)

// ProveLive re-fires the confirming experiment from a finding's repro spec.
// Always attaches a ProofBundle — validated only when checklist is fully Met.
func ProveLive(ctx context.Context, db *database.DB, ex *exchange.Engine, lab *identity.Lab, findingID string) (map[string]any, error) {
	f, err := db.GetFinding(ctx, findingID)
	if err != nil {
		return nil, err
	}
	// Always challenge first
	ch := validate.ChallengeFinding(f)
	out := map[string]any{
		"id": f.ID, "title": f.Title, "asset": f.Asset,
		"challenge": ch, "live": false,
	}
	if ch.Verdict == "reject" {
		validate.ApplyChallenge(&f, ch)
		f.UpdatedAt = time.Now().UTC()
		_ = db.UpsertFinding(ctx, f)
		out["prove"] = "failed_challenge"
		out["status"] = f.Status
		out["proof"] = validate.EvaluateProof(f, nil)
		return out, nil
	}

	spec, ok := repro.Extract(f.Reproduction)
	if !ok {
		// try infer from tags / curl / asset
		spec = repro.Spec{Target: f.Asset}
		for _, t := range f.Tags {
			if strings.HasPrefix(t, "pack:") {
				spec.Pack = strings.TrimPrefix(t, "pack:")
			}
			if strings.HasPrefix(t, "param:") {
				spec.Param = strings.TrimPrefix(t, "param:")
			}
			if t == "ropc" {
				spec.Pack = "auth.ropc"
			}
		}
		// Infer from curl repro lines
		if spec.Pack == "" || spec.Target == "" {
			spec = inferSpecFromFinding(f, spec)
		}
		if spec.Pack == "" && hasAnyTag(f.Tags, "ropc") {
			spec.Pack = "auth.ropc"
		}
		if spec.Pack == "" {
			out["prove"] = "no_repro_spec"
			out["hint"] = "finding lacks ---ares-repro--- block; re-run pack or ares pack run auth.ropc --target URL"
			proof := validate.EvaluateProof(f, &validate.LiveFacts{LiveRan: false})
			out["proof"] = proof
			out["next_actions"] = proof.NextActions
			return out, nil
		}
	}
	out["repro"] = spec
	out["live"] = true

	// Live path by pack class
	switch {
	case strings.Contains(spec.Pack, "oauth") || strings.Contains(spec.Pack, "redirect") ||
		strings.Contains(strings.ToLower(f.Title), "redirect"):
		param := spec.Param
		if param == "" {
			param = "returnUri"
		}
		dec, fr, err := validate.LiveRedirect(ctx, ex, spec.Target, param, spec.IdentityA)
		out["follow"] = fr
		out["decision"] = validate.CompactLive(dec, nil)
		if err != nil {
			out["prove"] = "error"
			out["error"] = err.Error()
			return attachProof(db, &f, out), nil
		}
		if fr.External {
			out["prove"] = "redirect_location_external"
			f.Tags = appendUniqueTags(f.Tags, "location_proved", "live_prove", "confirmed")
			f.Confidence = 0.92
			if !strings.Contains(f.Description, "[live_prove]") {
				f.Description += "\n[live_prove] external Location in redirect chain"
			}
		} else {
			out["prove"] = "redirect_no_external_exit"
			out["hint"] = "form may still reflect external URL; Location exit not observed — not proven impact"
		}
		return attachProof(db, &f, out), nil

	case strings.Contains(spec.Pack, "cors"):
		dec := validate.LiveCORS(ctx, ex, spec.Target, "")
		out["decision"] = validate.CompactLive(dec, nil)
		if dec.AllowCandidate {
			out["prove"] = "cors_live_impact"
			f.Tags = appendUniqueTags(f.Tags, "live_prove", "confirmed")
		} else {
			out["prove"] = "cors_not_exploitable"
			validate.ApplyChallenge(&f, validate.ChallengeVerdict{
				Verdict: "reject", NewStatus: "rejected", Reason: dec.Reason, Impact: dec.Impact,
			})
		}
		return attachProof(db, &f, out), nil

	case strings.Contains(spec.Pack, "authz.bola"):
		if lab != nil {
			if err := lab.RequireDualAuthz(ctx, spec.IdentityA, spec.IdentityB); err != nil {
				out["prove"] = "needs_session"
				out["error"] = err.Error()
				out["hint"] = "configure two identities for dual-session BOLA prove"
				return attachProof(db, &f, out), nil
			}
		}
		res, err := authz.RunBOLA(ctx, ex, lab, db, spec.Target, spec.Method, spec.Body, spec.IdentityA, spec.IdentityB, spec.Object)
		if err != nil {
			out["prove"] = "error"
			out["error"] = err.Error()
			return attachProof(db, &f, out), nil
		}
		out["bola"] = res.Compact
		if res.Interesting {
			out["prove"] = "authz_reconfirmed"
			f.Tags = appendUniqueTags(f.Tags, "live_prove", "confirmed", "bola_confirmed", "dual_session")
			f.Confidence = 0.9
		} else {
			out["prove"] = "authz_not_reproduced"
		}
		return attachProof(db, &f, out), nil

	case strings.HasPrefix(spec.Pack, "inject."), strings.HasPrefix(spec.Pack, "auth."):
		if strings.HasPrefix(spec.Pack, "auth.") {
			return proveAuthPack(ctx, db, ex, &f, spec, out), nil
		}
		opts := inject.Options{
			Target: spec.Target, Method: spec.Method, Body: spec.Body,
			ParamName: spec.Param, ParamWhere: spec.Where,
			IdentityID: spec.IdentityA, Stage: spec.Stage,
			MaxPayloads: 16, WAF: payload.WAFAuto, Pace: 40 * time.Millisecond,
			AllowTime: spec.AllowTime,
		}
		var res inject.Result
		var e error
		switch spec.Pack {
		case "inject.sqli":
			res, e = inject.RunSQLi(ctx, ex, db, opts)
		case "inject.xss":
			res, e = inject.RunXSS(ctx, ex, db, opts)
		case "inject.ssrf":
			res, e = inject.RunSSRF(ctx, ex, db, opts)
		case "inject.ssti":
			res, e = inject.RunSSTI(ctx, ex, db, opts)
		case "inject.lfi":
			res, e = inject.RunLFI(ctx, ex, db, opts)
		case "inject.cmd":
			res, e = inject.RunCMD(ctx, ex, db, opts)
		default:
			out["prove"] = "pack_not_supported_live"
			return attachProof(db, &f, out), nil
		}
		if e != nil {
			out["prove"] = "error"
			out["error"] = e.Error()
			return attachProof(db, &f, out), nil
		}
		out["pack_result"] = res.Compact
		if res.Confirmed && res.Interesting {
			out["prove"] = "inject_reconfirmed"
			f.Tags = appendUniqueTags(f.Tags, "live_prove", "confirmed")
			if res.Class != "" {
				f.Tags = appendUniqueTags(f.Tags, res.Class)
			}
			f.Confidence = res.Confidence
		} else {
			out["prove"] = "inject_not_reproduced"
			out["skipped"] = res.Skipped
		}
		return attachProof(db, &f, out), nil
	default:
		// Heuristic: ROPC/oauth findings without pack tag
		if hasAnyTag(f.Tags, "ropc") || strings.Contains(strings.ToLower(f.Title+f.Description), "password credentials") ||
			strings.Contains(strings.ToLower(f.Title), "ropc") {
			spec.Pack = "auth.ropc"
			if spec.Target == "" {
				spec.Target = f.Asset
			}
			return proveAuthPack(ctx, db, ex, &f, spec, out), nil
		}
		out["prove"] = "unknown_pack"
		out["hint"] = fmt.Sprintf("no live prove path for pack %q — attach ---ares-repro--- or re-run pack", spec.Pack)
		return attachProof(db, &f, out), nil
	}
}

func proveAuthPack(ctx context.Context, db *database.DB, ex *exchange.Engine, f *model.Finding, spec repro.Spec, out map[string]any) map[string]any {
	target := spec.Target
	if target == "" {
		target = f.Asset
	}
	switch {
	case strings.Contains(spec.Pack, "ropc") || strings.Contains(spec.Pack, "oidc") || hasAnyTag(f.Tags, "ropc"):
		clientID := ""
		if spec.Extra != nil {
			clientID = spec.Extra["client_id"]
		}
		if clientID == "" {
			// parse from body
			if strings.Contains(spec.Body, "client_id=") {
				for _, part := range strings.Split(spec.Body, "&") {
					if strings.HasPrefix(part, "client_id=") {
						clientID = strings.TrimPrefix(part, "client_id=")
					}
				}
			}
		}
		res, err := auth.ProveROPC(ctx, ex, db, target, clientID)
		if err != nil {
			out["prove"] = "error"
			out["error"] = err.Error()
			return attachProof(db, f, out)
		}
		out["ropc"] = res.Compact
		out["live"] = true
		if res.Interesting {
			if token, _ := res.Compact["token_issued"].(bool); token {
				out["prove"] = "ropc_token_issued"
				f.Tags = appendUniqueTags(f.Tags, "live_prove", "confirmed", "token_issued", "ropc")
			} else {
				out["prove"] = "ropc_grant_enabled"
				f.Tags = appendUniqueTags(f.Tags, "live_prove", "confirmed", "grant_enabled", "ropc")
			}
			f.Confidence = 0.9
		} else {
			out["prove"] = "ropc_not_enabled"
			out["hint"] = "password grant disabled or ambiguous — not a bug"
		}
		return attachProof(db, f, out)
	case strings.Contains(spec.Pack, "jwt"):
		token := ""
		if spec.Extra != nil {
			token = spec.Extra["token"]
		}
		res, err := auth.RunJWT(ctx, ex, db, target, spec.Method, token, spec.IdentityA)
		if err != nil {
			out["prove"] = "error"
			out["error"] = err.Error()
			return attachProof(db, f, out)
		}
		out["jwt"] = res.Compact
		out["live"] = true
		if res.Interesting {
			out["prove"] = "jwt_reconfirmed"
			f.Tags = appendUniqueTags(f.Tags, "live_prove", "confirmed", "jwt")
		} else {
			out["prove"] = "jwt_not_reproduced"
		}
		return attachProof(db, f, out)
	case strings.Contains(spec.Pack, "oauth"):
		res, err := auth.RunOAuth(ctx, ex, db, target, spec.Method, spec.IdentityA)
		if err != nil {
			out["prove"] = "error"
			out["error"] = err.Error()
			return attachProof(db, f, out)
		}
		out["oauth"] = res.Compact
		out["live"] = true
		if res.Interesting {
			out["prove"] = "oauth_reconfirmed"
			f.Tags = appendUniqueTags(f.Tags, "live_prove", "confirmed")
		} else {
			out["prove"] = "oauth_not_reproduced"
		}
		return attachProof(db, f, out)
	default:
		out["prove"] = "auth_manual_or_pack_rerun"
		out["hint"] = "re-run: ares pack run " + spec.Pack + " --target " + target
		return attachProof(db, f, out)
	}
}

// RetestFinding runs ProveLive then evaluates the concrete impact checklist.
// Model-facing loop: read next_actions until proof.proven.
func RetestFinding(ctx context.Context, db *database.DB, ex *exchange.Engine, lab *identity.Lab, findingID string) (map[string]any, error) {
	res, err := ProveLive(ctx, db, ex, lab, findingID)
	if err != nil {
		return nil, err
	}
	// reload after prove mutations
	f, err := db.GetFinding(ctx, findingID)
	if err != nil {
		return res, nil
	}
	facts := validate.FactsFromProveMap(res)
	proof := validate.EvaluateProof(f, &facts)
	validate.ApplyProofTags(&f, proof)
	f.Status = validate.StatusAfterProof(f.Status, proof)
	// never validate high-blast without human_approved
	if f.Status == "validated" && proof.NeedsHuman && !hasAnyTag(f.Tags, "human_approved") {
		f.Status = "needs_human"
	}
	f.UpdatedAt = time.Now().UTC()
	_ = db.UpsertFinding(ctx, f)
	res["proof"] = proof
	res["next_actions"] = proof.NextActions
	res["status"] = f.Status
	res["retest"] = true
	if proof.Proven && proof.NeedsHuman {
		res["hint"] = "technical proof complete — ares finding approve " + f.ID
	} else if proof.CanValidate {
		res["hint"] = "proven — ares finding validate " + f.ID
	} else if len(proof.NextActions) > 0 {
		res["hint"] = proof.NextActions[0]
	}
	return res, nil
}

func attachProof(db *database.DB, f *model.Finding, out map[string]any) map[string]any {
	facts := validate.FactsFromProveMap(out)
	// ensure live_ran reflects out
	if live, ok := out["live"].(bool); ok {
		facts.LiveRan = live || facts.LiveRan
	}
	proof := validate.EvaluateProof(*f, &facts)
	validate.ApplyProofTags(f, proof)
	// status from proof — never auto-validated unless can_validate
	prev := f.Status
	if prev == "rejected" && out["prove"] == "cors_not_exploitable" {
		// keep rejected
	} else if out["prove"] == "authz_not_reproduced" {
		f.Status = "rejected"
	} else {
		f.Status = validate.StatusAfterProof(prev, proof)
	}
	if f.Status == "validated" && proof.NeedsHuman && !hasAnyTag(f.Tags, "human_approved") {
		f.Status = "needs_human"
	}
	f.UpdatedAt = time.Now().UTC()
	if db != nil {
		_ = db.UpsertFinding(context.Background(), *f)
	}
	out["proof"] = proof
	out["next_actions"] = proof.NextActions
	out["status"] = f.Status
	if proof.Proven && proof.NeedsHuman {
		out["hint"] = "technical proof complete — ares finding approve " + f.ID
	} else if proof.CanValidate {
		out["hint"] = "proven — ares finding validate " + f.ID
	} else if len(proof.NextActions) > 0 {
		out["hint"] = proof.NextActions[0]
	}
	return out
}

func appendUniqueTags(tags []string, add ...string) []string {
	seen := map[string]bool{}
	for _, t := range tags {
		seen[t] = true
	}
	for _, a := range add {
		if a == "" || seen[a] {
			continue
		}
		tags = append(tags, a)
		seen[a] = true
	}
	return tags
}

func hasAnyTag(tags []string, want string) bool {
	for _, t := range tags {
		if t == want {
			return true
		}
	}
	return false
}

// inferSpecFromFinding recovers repro from curl text / tags when machine block missing.
func inferSpecFromFinding(f model.Finding, base repro.Spec) repro.Spec {
	s := base
	low := strings.ToLower(f.Title + " " + f.Description + " " + f.Reproduction)
	if s.Target == "" {
		s.Target = f.Asset
	}
	// curl -X POST 'https://...'
	if strings.Contains(f.Reproduction, "http") {
		for _, part := range strings.Fields(f.Reproduction) {
			p := strings.Trim(part, "'\"")
			if strings.HasPrefix(p, "http://") || strings.HasPrefix(p, "https://") {
				s.Target = p
				break
			}
		}
	}
	if s.Pack == "" {
		switch {
		case strings.Contains(low, "ropc") || strings.Contains(low, "grant_type=password") || strings.Contains(low, "password credentials"):
			s.Pack = "auth.ropc"
			s.Method = "POST"
			s.Class = "ropc"
		case strings.Contains(low, "jwt") || strings.Contains(low, "alg:none") || strings.Contains(low, "alg=none"):
			s.Pack = "auth.jwt"
		case strings.Contains(low, "redirect") || strings.Contains(low, "returnuri") || strings.Contains(low, "oauth"):
			s.Pack = "auth.oauth"
		case strings.Contains(low, "bola") || strings.Contains(low, "idor"):
			s.Pack = "authz.bola"
		case strings.Contains(low, "sqli"):
			s.Pack = "inject.sqli"
		case strings.Contains(low, "xss"):
			s.Pack = "inject.xss"
		case strings.Contains(low, "ssrf"):
			s.Pack = "inject.ssrf"
		}
	}
	if strings.Contains(low, "client_id=") || strings.Contains(low, "client_id") {
		// extract client_id=value
		for _, tok := range strings.FieldsFunc(f.Reproduction+" "+f.Description, func(r rune) bool {
			return r == '&' || r == ' ' || r == '\'' || r == '"' || r == ';'
		}) {
			if strings.HasPrefix(tok, "client_id=") {
				if s.Extra == nil {
					s.Extra = map[string]string{}
				}
				s.Extra["client_id"] = strings.TrimPrefix(tok, "client_id=")
			}
		}
	}
	return s
}
