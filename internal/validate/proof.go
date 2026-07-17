// Package validate — proof-first impact validation.
// Candidates are not bugs. Validated means every required concrete check is Met.
// No "if an attacker could…" — only demonstrated impact.
package validate

import (
	"fmt"
	"strings"

	"github.com/pratik90908/ARES/internal/impact"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/repro"
)

// CheckItem is one concrete requirement for proven impact.
type CheckItem struct {
	ID       string `json:"id"`
	Required bool   `json:"required"`
	Met      bool   `json:"met"`
	Evidence string `json:"evidence,omitempty"`
	How      string `json:"how"`
}

// LiveFacts are observations from a live retest (adversarial re-fire).
// Empty/zero means "not observed this run" — static tags on the finding may still satisfy checks.
type LiveFacts struct {
	LiveRan         bool   `json:"live_ran"`
	Reconfirmed     bool   `json:"reconfirmed"`
	ExternalLoc     bool   `json:"external_location"`
	CORSExploitable bool   `json:"cors_exploitable"`
	InternalContent bool   `json:"internal_content"` // metadata/file/oob body, not echo
	PayloadEcho     bool   `json:"payload_echo"`
	DualSession     bool   `json:"dual_session"`
	CrossAccess     bool   `json:"cross_access"`
	BodySensitive   bool   `json:"body_sensitive"`
	BooleanDiff     bool   `json:"boolean_diff"`
	TimeDiff        bool   `json:"time_diff"`
	ErrorDBFP       bool   `json:"error_db_fp"`
	ReflectCtx      bool   `json:"reflect_ctx"`
	TokenIssued     bool   `json:"token_issued"`
	OOBHit          bool   `json:"oob_hit"`
	ProveCode       string `json:"prove_code,omitempty"`
	Detail          string `json:"detail,omitempty"`
}

// ProofBundle is the only path to status=validated.
// Models should loop on NextActions until Proven.
type ProofBundle struct {
	FindingID     string       `json:"finding_id"`
	Impact        impact.Class `json:"impact"`
	Pack          string       `json:"pack,omitempty"`
	Class         string       `json:"class,omitempty"`
	Checks        []CheckItem  `json:"checks"`
	RequiredMet   int          `json:"required_met"`
	RequiredTotal int          `json:"required_total"`
	Proven        bool         `json:"proven"`
	CanValidate   bool         `json:"can_validate"`
	LiveProved    bool         `json:"live_proved"`
	NeedsHuman    bool         `json:"needs_human"`
	NextActions   []string     `json:"next_actions"`
	Gaps          []string     `json:"gaps"`
	Summary       string       `json:"summary"`
	Facts         LiveFacts    `json:"facts,omitempty"`
}

// NeedsHumanApprove is true for high-blast-radius impacts even after technical proof.
func NeedsHumanApprove(c impact.Class) bool {
	switch c {
	case impact.RCE, impact.AccountTakeover, impact.Financial,
		impact.ObjectAuthz, impact.AuthBypass, impact.PrivilegeEsc,
		impact.SSRFInternal, impact.Phishing:
		return true
	default:
		return false
	}
}

// BuildChecklist returns required concrete checks for an impact class / pack.
func BuildChecklist(imp impact.Class, pack, class string) []CheckItem {
	pack = strings.ToLower(pack)
	class = strings.ToLower(class)
	sourceReviewed := class == "business_logic" || strings.Contains(pack, "source_review")
	var items []CheckItem

	// Universal: must be a reportable impact class
	items = append(items, CheckItem{
		ID: "impact_reportable", Required: true,
		How: "impact class must be reportable (not recon/none)",
	})

	// Universal: machine repro so retest is deterministic
	items = append(items, CheckItem{
		ID: "has_repro", Required: true,
		How: "attach ---ares-repro--- via pack promote, or ensure asset+pack tags exist for live re-fire",
	})

	// Universal: live adversarial retest (except pure policy misconfigs that prove via token issue)
	liveRequired := !sourceReviewed
	if hasAuthMisconfigPath(pack, class) {
		// ROPC/JWT can prove via concrete token response; still prefer live retest
		liveRequired = true
	}
	items = append(items, CheckItem{
		ID: "live_retest", Required: liveRequired,
		How: "ares finding retest <id>  OR  ares finding prove <id> --live — must reconfirm oracle",
	})

	switch imp {
	case impact.ObjectAuthz:
		items = append(items,
			CheckItem{ID: "dual_identities", Required: true,
				How: "configure two identities; repro.identity_a + identity_b; lab.RequireDualAuthz"},
			CheckItem{ID: "cross_access", Required: true,
				How: "identity B must read/write A's object id with success + sensitive body (not login HTML)"},
			CheckItem{ID: "not_same_response", Required: false,
				How: "prefer status/body divergence between A-owned vs B-as-A"},
		)
	case impact.AuthBypass:
		if sourceReviewed {
			items = append(items,
				CheckItem{ID: "source_to_sink", Required: true,
					How: "trace attacker-controlled identity through the exact deployed handler to the privileged sink and attach evidence"},
				CheckItem{ID: "deployed_surface", Required: true,
					How: "corroborate that the reviewed path is exposed in the assessed deployment"},
				CheckItem{ID: "safe_repro", Required: true,
					How: "run a deterministic exact-handler regression without triggering the high-blast-radius sink"},
			)
		} else {
			items = append(items,
				CheckItem{ID: "concrete_bypass", Required: true,
					How: "demonstrate bypass: access_token issued (ROPC), alg-none JWT accepted, or unauth 200 on protected API with sensitive body"},
			)
		}
	case impact.PrivilegeEsc:
		items = append(items,
			CheckItem{ID: "elevated_field", Required: true,
				How: "mass-assign accepted: privileged field persisted and effective (role/admin flag)"},
		)
	case impact.SSRFInternal:
		items = append(items,
			CheckItem{ID: "internal_content", Required: true,
				How: "response contains cloud metadata keys, internal file signature, or OOB hit — not the payload URL echoed in HTML/redirect"},
			CheckItem{ID: "not_payload_echo", Required: true,
				How: "oracle must reject reflection of 169.254.169.254 / file path in redirect body"},
		)
	case impact.RCE:
		items = append(items,
			CheckItem{ID: "rce_oracle", Required: true,
				How: "time differential, OOB callback, or eval output (math/result) reconfirmed live — not WAF delay"},
		)
	case impact.Phishing:
		items = append(items,
			CheckItem{ID: "external_location", Required: true,
				How: "HTTP Location chain leaves origin host (ares live redirect / prove). Form reflection alone is NOT proven impact"},
		)
	case impact.UnauthRead:
		switch {
		case strings.Contains(pack, "sqli") || class == "boolean" || class == "error" || class == "time":
			items = append(items, CheckItem{ID: "sqli_differential", Required: true,
				How: "boolean true/false body divergence, confirmed time delta, or strong DB error fingerprint — live reconfirm"})
		case strings.Contains(pack, "xss") || class == "reflect" || class == "reflect_ctx":
			items = append(items, CheckItem{ID: "executable_context", Required: true,
				How: "payload breaks into executable context (reflect_ctx), not plain text/attr reflection"})
		case strings.Contains(pack, "cors") || class == "cors":
			items = append(items, CheckItem{ID: "cors_data_response", Required: true,
				How: "ACAO on data response (GET/POST), not OPTIONS-only; credentials pair must be browser-valid"})
		default:
			items = append(items, CheckItem{ID: "data_exfil_signal", Required: true,
				How: "demonstrate actual data returned without auth (body/content), not error text alone"})
		}
	case impact.AccountTakeover, impact.Financial:
		items = append(items, CheckItem{ID: "end_to_end_effect", Required: true,
			How: "show end-state change (session as victim, balance/price change) with evidence ids"})
	case impact.Recon, impact.None, "":
		// no additional — impact_reportable will fail
	default:
		items = append(items, CheckItem{ID: "class_specific_proof", Required: true,
			How: "provide live proof artifacts for this impact class"})
	}

	return items
}

func hasAuthMisconfigPath(pack, class string) bool {
	return strings.Contains(pack, "oauth") || strings.Contains(pack, "oidc") ||
		strings.Contains(pack, "jwt") || class == "jwt" || class == "ropc" ||
		class == "oauth"
}

// EvaluateProof scores a finding against the concrete checklist.
// Pass facts from a live retest when available; nil uses only stored tags/text.
func EvaluateProof(f model.Finding, facts *LiveFacts) ProofBundle {
	class, pack, _ := inferFromFinding(f)
	imp := impact.ParseTag(f.Tags)
	if imp == "" {
		imp = impact.FromOracle(class, append(f.Tags, pack), hasTag(f.Tags, "confirmed") || f.Confidence >= 0.75)
	}
	// ROPC / password grant override
	low := strings.ToLower(f.Description + " " + f.Title + " " + f.Impact)
	if strings.Contains(low, "ropc") || strings.Contains(low, "grant_type=password") ||
		strings.Contains(low, "password credentials") || hasTag(f.Tags, "ropc") {
		imp = impact.AuthBypass
		if pack == "" {
			pack = "auth.oidc"
		}
		if class == "" {
			class = "ropc"
		}
	}

	var lf LiveFacts
	if facts != nil {
		lf = *facts
	}
	// Infer facts from tags when live facts not provided
	if hasTag(f.Tags, "live_prove") {
		lf.LiveRan = true
		// live_prove alone means retest ran; reconfirm needs confirmed or success codes
		if hasTag(f.Tags, "confirmed") || hasTag(f.Tags, "location_proved") || hasTag(f.Tags, "proof:proven") {
			lf.Reconfirmed = true
		}
	}
	if hasTag(f.Tags, "location_proved") {
		lf.ExternalLoc = true
		lf.Reconfirmed = true
		lf.LiveRan = true
	}
	if hasTag(f.Tags, "proof:proven") {
		lf.Reconfirmed = true
		lf.LiveRan = true
	}

	checks := BuildChecklist(imp, pack, class)
	for i := range checks {
		checks[i] = scoreCheck(checks[i], f, pack, class, imp, lf, low)
	}

	p := ProofBundle{
		FindingID: f.ID, Impact: imp, Pack: pack, Class: class,
		Checks: checks, Facts: lf, NeedsHuman: NeedsHumanApprove(imp),
	}
	for _, c := range checks {
		if !c.Required {
			continue
		}
		p.RequiredTotal++
		if c.Met {
			p.RequiredMet++
		} else {
			p.Gaps = append(p.Gaps, c.ID+": "+c.How)
			p.NextActions = append(p.NextActions, c.How)
		}
	}
	p.LiveProved = lf.LiveRan && (lf.Reconfirmed || lf.ExternalLoc || lf.CORSExploitable ||
		lf.TokenIssued || lf.InternalContent || lf.CrossAccess || lf.BooleanDiff ||
		lf.TimeDiff || lf.ReflectCtx || lf.OOBHit)
	p.Proven = p.RequiredTotal > 0 && p.RequiredMet == p.RequiredTotal && imp.Reportable()
	// CanValidate: fully proven; critical classes still need human_approved tag
	if p.Proven {
		if p.NeedsHuman {
			p.CanValidate = hasTag(f.Tags, "human_approved")
			if !p.CanValidate {
				p.NextActions = append(p.NextActions,
					fmt.Sprintf("technical proof complete — ares finding approve %s  (human dual-control)", f.ID))
			}
		} else {
			p.CanValidate = true
		}
	} else {
		p.CanValidate = false
		// Leading retest hint for models
		if f.ID != "" {
			p.NextActions = prependUnique(p.NextActions,
				fmt.Sprintf("ares finding retest %s   # live adversarial re-checks until proven=true", f.ID))
		}
	}

	switch {
	case !imp.Reportable():
		p.Summary = "not a bug: impact is recon/none — do not report"
	case p.Proven && p.CanValidate:
		p.Summary = "PROVEN concrete impact — may set validated"
	case p.Proven && p.NeedsHuman:
		p.Summary = "technically proven — awaiting human approve (high-blast class)"
	case p.RequiredMet > 0:
		p.Summary = fmt.Sprintf("partial proof %d/%d required checks — close gaps before validate", p.RequiredMet, p.RequiredTotal)
	default:
		p.Summary = "no concrete impact proven — candidate only"
	}
	// De-noise next_actions: drop circular "retest this id" duplicates; keep concrete how-tos
	p.NextActions = dedupeActions(p.NextActions, f.ID)
	return p
}

func dedupeActions(actions []string, findingID string) []string {
	seen := map[string]bool{}
	var out []string
	retestSelf := "ares finding retest " + findingID
	for _, a := range actions {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		// collapse placeholder retest lines when we already lead with retest
		if strings.Contains(a, "ares finding retest <id>") {
			if findingID != "" {
				a = retestSelf + "  # " + strings.TrimPrefix(a, "ares finding retest <id>")
			}
		}
		if seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
	}
	return out
}

func scoreCheck(c CheckItem, f model.Finding, pack, class string, imp impact.Class, lf LiveFacts, low string) CheckItem {
	spec, hasSpec := repro.Extract(f.Reproduction)
	switch c.ID {
	case "impact_reportable":
		c.Met = imp.Reportable()
		if c.Met {
			c.Evidence = "impact:" + string(imp)
		}
	case "has_repro":
		sourceReviewed := class == "business_logic" || strings.Contains(pack, "source_review")
		c.Met = hasSpec || (f.Asset != "" && pack != "") || lf.LiveRan ||
			(sourceReviewed && strings.TrimSpace(f.Reproduction) != "")
		if hasSpec {
			c.Evidence = "repro pack=" + spec.Pack + " target=" + spec.Target
		} else if f.Asset != "" && pack != "" {
			c.Evidence = "inferred from asset+pack tags"
		} else if lf.LiveRan {
			c.Evidence = "live retest executed"
		} else if sourceReviewed && strings.TrimSpace(f.Reproduction) != "" {
			c.Evidence = "source-review machine repro supplied"
		}
	case "live_retest":
		// Must have run live AND reconfirmed (or class-specific success)
		ok := lf.LiveRan && (lf.Reconfirmed || lf.ExternalLoc || lf.CORSExploitable ||
			lf.TokenIssued || lf.InternalContent || lf.CrossAccess || lf.OOBHit)
		if !ok && hasTag(f.Tags, "live_prove") && hasTag(f.Tags, "confirmed") {
			ok = true
		}
		// ROPC grant path reconfirmed live
		if !ok && hasTag(f.Tags, "live_prove") && (hasTag(f.Tags, "grant_enabled") || hasTag(f.Tags, "token_issued") || hasTag(f.Tags, "ropc")) {
			ok = true
		}
		if !ok && lf.TokenIssued {
			ok = true
		}
		c.Met = ok
		if c.Met {
			c.Evidence = "live_prove reconfirmed"
			if lf.ProveCode != "" {
				c.Evidence = lf.ProveCode
			}
		}
	case "dual_identities":
		c.Met = (hasSpec && spec.IdentityA != "" && spec.IdentityB != "") || lf.DualSession ||
			hasTag(f.Tags, "dual_session")
		if c.Met {
			c.Evidence = "identity_a/b present"
		}
	case "cross_access":
		c.Met = lf.CrossAccess || hasTag(f.Tags, "bola_confirmed") ||
			(hasTag(f.Tags, "confirmed") && hasTag(f.Tags, "live_prove") &&
				(strings.Contains(pack, "bola") || hasTag(f.Tags, "bola")))
		if c.Met {
			c.Evidence = "cross-object access reconfirmed"
		}
	case "not_same_response":
		c.Met = lf.BodySensitive || lf.CrossAccess
	case "concrete_bypass":
		// ROPC: grant_enabled (invalid_grant not unauthorized_client) is concrete proof of password grant
		c.Met = lf.TokenIssued ||
			hasTag(f.Tags, "token_issued") ||
			hasTag(f.Tags, "grant_enabled") ||
			(strings.Contains(low, "access_token") && (hasTag(f.Tags, "confirmed") || f.Confidence >= 0.85)) ||
			(strings.Contains(low, "invalid_grant") && hasTag(f.Tags, "ropc")) ||
			(strings.Contains(low, "alg:none") && hasTag(f.Tags, "confirmed")) ||
			(hasTag(f.Tags, "live_prove") && hasTag(f.Tags, "confirmed") &&
				(strings.Contains(pack, "jwt") || strings.Contains(pack, "ropc") || class == "jwt" || class == "ropc" || hasTag(f.Tags, "ropc")))
		if c.Met {
			c.Evidence = "bypass artifact present"
		}
	case "source_to_sink":
		c.Met = hasTag(f.Tags, "source_to_sink") && hasTag(f.Tags, "confirmed") &&
			len(f.EvidenceIDs) > 0 && strings.TrimSpace(f.Reproduction) != ""
		if c.Met {
			c.Evidence = "exact source-to-sink trace and evidence attached"
		}
	case "deployed_surface":
		c.Met = hasTag(f.Tags, "live_ingress_corroborated") && len(f.EvidenceIDs) > 0
		if c.Met {
			c.Evidence = "live assessed ingress corroborated"
		}
	case "safe_repro":
		c.Met = hasTag(f.Tags, "exact_handler_test") && hasTag(f.Tags, "confirmed") &&
			strings.TrimSpace(f.Reproduction) != ""
		if c.Met {
			c.Evidence = "exact-handler regression passed"
		}
	case "elevated_field":
		c.Met = hasTag(f.Tags, "confirmed") && (hasTag(f.Tags, "mass_assign") || strings.Contains(pack, "mass")) &&
			(hasTag(f.Tags, "live_prove") || lf.Reconfirmed)
		if c.Met {
			c.Evidence = "mass-assign confirmed live"
		}
	case "internal_content":
		// Reject known FP language
		echoFP := strings.Contains(low, "echo") || strings.Contains(low, "reflected") ||
			strings.Contains(low, "payload echo") || lf.PayloadEcho
		c.Met = (lf.InternalContent || lf.OOBHit ||
			(hasTag(f.Tags, "confirmed") && hasTag(f.Tags, "live_prove") &&
				(hasTag(f.Tags, "metadata") || hasTag(f.Tags, "file") || hasTag(f.Tags, "oob") ||
					class == "metadata" || class == "file" || class == "oob"))) && !echoFP
		if echoFP && !lf.InternalContent {
			c.Met = false
			c.Evidence = "payload echo / reflection FP — not internal content"
		} else if c.Met {
			c.Evidence = "internal content or OOB"
		}
	case "not_payload_echo":
		c.Met = !lf.PayloadEcho && !strings.Contains(low, "payload echo") &&
			!strings.Contains(low, "reflection fp")
		// if we have confirmed live metadata without echo language, OK
		if hasTag(f.Tags, "live_prove") && hasTag(f.Tags, "confirmed") && !lf.PayloadEcho {
			c.Met = true
		}
		if strings.Contains(low, "[challenge]") && strings.Contains(low, "echo") {
			c.Met = false
		}
		if c.Met {
			c.Evidence = "not a reflection FP"
		}
	case "rce_oracle":
		c.Met = lf.TimeDiff || lf.OOBHit ||
			(hasTag(f.Tags, "confirmed") && hasTag(f.Tags, "live_prove") &&
				(class == "time" || class == "oob" || class == "eval" ||
					hasTag(f.Tags, "eval") || hasTag(f.Tags, "time") || hasTag(f.Tags, "oob")))
		if c.Met {
			c.Evidence = "rce oracle live"
		}
	case "external_location":
		c.Met = lf.ExternalLoc || hasTag(f.Tags, "location_proved")
		// Form reflect alone never enough
		if !c.Met && (strings.Contains(low, "reflected") && !strings.Contains(low, "location")) {
			c.Met = false
		}
		if c.Met {
			c.Evidence = "external Location hop observed"
		}
	case "sqli_differential":
		c.Met = lf.BooleanDiff || lf.TimeDiff || lf.ErrorDBFP ||
			(hasTag(f.Tags, "confirmed") && hasTag(f.Tags, "live_prove") &&
				(class == "boolean" || class == "time" || hasTag(f.Tags, "boolean") || hasTag(f.Tags, "time")))
		// strong error with live
		if !c.Met && class == "error" && hasTag(f.Tags, "confirmed") && hasTag(f.Tags, "live_prove") && f.Confidence >= 0.85 {
			c.Met = true
		}
		if c.Met {
			c.Evidence = "sqli differential live"
		}
	case "executable_context":
		c.Met = lf.ReflectCtx || class == "reflect_ctx" || hasTag(f.Tags, "reflect_ctx") ||
			(hasTag(f.Tags, "confirmed") && hasTag(f.Tags, "live_prove") && strings.Contains(pack, "xss"))
		if class == "reflect" && !lf.ReflectCtx && !hasTag(f.Tags, "reflect_ctx") {
			c.Met = false
		}
		if c.Met {
			c.Evidence = "executable context breakout"
		}
	case "cors_data_response":
		c.Met = lf.CORSExploitable || (hasTag(f.Tags, "live_prove") && hasTag(f.Tags, "confirmed") &&
			!strings.Contains(low, "preflight only") && !strings.Contains(low, "preflight-only"))
		if strings.Contains(low, "preflight only") || strings.Contains(low, "preflight-only") {
			c.Met = false
		}
		if c.Met {
			c.Evidence = "ACAO on data response"
		}
	case "data_exfil_signal":
		c.Met = hasTag(f.Tags, "confirmed") && hasTag(f.Tags, "live_prove") && f.Confidence >= 0.8
		if c.Met {
			c.Evidence = "confirmed live data access"
		}
	case "end_to_end_effect":
		c.Met = hasTag(f.Tags, "confirmed") && hasTag(f.Tags, "live_prove") && len(f.EvidenceIDs) > 0
		if c.Met {
			c.Evidence = "e2e evidence attached"
		}
	case "class_specific_proof":
		c.Met = hasTag(f.Tags, "confirmed") && hasTag(f.Tags, "live_prove")
	default:
		// unknown check id — fail closed if required
		c.Met = false
	}
	return c
}

func prependUnique(actions []string, first string) []string {
	for _, a := range actions {
		if a == first {
			return actions
		}
	}
	return append([]string{first}, actions...)
}

// ApplyProofTags annotates finding tags from a proof evaluation (caller persists).
func ApplyProofTags(f *model.Finding, p ProofBundle) {
	// strip prior proof: tags
	var tags []string
	for _, t := range f.Tags {
		if strings.HasPrefix(t, "proof:") {
			continue
		}
		tags = append(tags, t)
	}
	if p.Proven {
		tags = append(tags, "proof:proven")
	} else if p.RequiredMet > 0 {
		tags = append(tags, "proof:partial")
	} else {
		tags = append(tags, "proof:none")
	}
	tags = append(tags, fmt.Sprintf("proof:%d/%d", p.RequiredMet, p.RequiredTotal))
	f.Tags = tags

	note := fmt.Sprintf("\n\n[proof] proven=%v can_validate=%v %s", p.Proven, p.CanValidate, p.Summary)
	if !strings.Contains(f.Description, "[proof]") {
		f.Description += note
	} else {
		// replace last proof annotation roughly
		if i := strings.LastIndex(f.Description, "[proof]"); i >= 0 {
			// keep text before [proof], append new
			// also strip prior [proof] block end at next [ or end
			f.Description = strings.TrimSpace(f.Description[:i]) + note
		}
	}
}

// FactsFromProveMap maps conductor.ProveLive JSON-ish result into LiveFacts.
func FactsFromProveMap(m map[string]any) LiveFacts {
	lf := LiveFacts{}
	if m == nil {
		return lf
	}
	if live, ok := m["live"].(bool); ok && live {
		lf.LiveRan = true
	}
	code, _ := m["prove"].(string)
	lf.ProveCode = code
	lf.Detail, _ = m["error"].(string)
	if lf.Detail == "" {
		if h, ok := m["hint"].(string); ok {
			lf.Detail = h
		}
	}

	switch code {
	case "redirect_location_external":
		lf.Reconfirmed = true
		lf.ExternalLoc = true
	case "cors_live_impact":
		lf.Reconfirmed = true
		lf.CORSExploitable = true
	case "authz_reconfirmed":
		lf.Reconfirmed = true
		lf.CrossAccess = true
		lf.DualSession = true
	case "inject_reconfirmed":
		lf.Reconfirmed = true
		// inspect pack_result if present
		if pr, ok := m["pack_result"].(map[string]any); ok {
			enrichFromPackCompact(pr, &lf)
		}
	case "token_issued", "ropc_token_issued", "ropc_grant_enabled", "ropc_reconfirmed":
		lf.LiveRan = true
		lf.Reconfirmed = true
		if code == "token_issued" || code == "ropc_token_issued" {
			lf.TokenIssued = true
		}
	case "failed_challenge", "cors_not_exploitable", "authz_not_reproduced",
		"inject_not_reproduced", "redirect_no_external_exit":
		lf.LiveRan = true
		lf.Reconfirmed = false
	case "no_repro_spec", "needs_session", "unknown_pack", "pack_not_supported_live", "offline":
		// live may be false
	default:
		if strings.Contains(code, "reconfirm") || strings.HasSuffix(code, "_proved") || strings.Contains(code, "ropc") {
			lf.Reconfirmed = true
			lf.LiveRan = true
		}
	}

	// follow chain external
	if fr, ok := m["follow"].(map[string]any); ok {
		if ext, ok := fr["external"].(bool); ok && ext {
			lf.ExternalLoc = true
			lf.Reconfirmed = true
		}
	}

	if pr, ok := m["pack_result"].(map[string]any); ok {
		enrichFromPackCompact(pr, &lf)
	}
	if bola, ok := m["bola"].(map[string]any); ok {
		if intf, ok := bola["interesting"].(bool); ok && intf {
			lf.CrossAccess = true
			lf.Reconfirmed = true
		}
		lf.DualSession = true
	}
	return lf
}

func enrichFromPackCompact(pr map[string]any, lf *LiveFacts) {
	if c, ok := pr["class"].(string); ok {
		switch strings.ToLower(c) {
		case "boolean":
			lf.BooleanDiff = true
		case "time":
			lf.TimeDiff = true
		case "error":
			lf.ErrorDBFP = true
		case "reflect_ctx":
			lf.ReflectCtx = true
		case "metadata", "file":
			lf.InternalContent = true
		case "oob":
			lf.OOBHit = true
			lf.InternalContent = true
		case "eval":
			// RCE-ish
			lf.TimeDiff = true // treat as strong oracle met via eval path using time-like
		}
	}
	if conf, ok := pr["confirmed"].(bool); ok && conf {
		lf.Reconfirmed = true
	}
	// reason may mention echo
	if r, ok := pr["reason"].(string); ok {
		rl := strings.ToLower(r)
		if strings.Contains(rl, "echo") || (strings.Contains(rl, "reflect") && strings.Contains(rl, "payload")) {
			lf.PayloadEcho = true
			lf.InternalContent = false
		}
	}
}

// StatusAfterProof returns the finding status that should be applied after proof eval.
// Never returns "validated" unless CanValidate.
func StatusAfterProof(current string, p ProofBundle) string {
	if p.CanValidate {
		return "validated"
	}
	if !p.Impact.Reportable() {
		return "rejected"
	}
	if p.Proven && p.NeedsHuman {
		return "needs_human"
	}
	// partial or unproven
	switch current {
	case "validated":
		// demote — lost proof
		if p.NeedsHuman {
			return "needs_human"
		}
		return "candidate"
	case "rejected":
		return "rejected"
	case "needs_human":
		return "needs_human"
	default:
		if p.NeedsHuman || p.RequiredMet > 0 {
			return "needs_human"
		}
		return "candidate"
	}
}
