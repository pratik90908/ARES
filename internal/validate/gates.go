// Package validate implements skeptical impact gates for findings.
// Candidates must survive gates before validation; recon noise dies here.
package validate

import (
	"net/url"
	"strings"

	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/impact"
)

// GateResult is one gate check.
type GateResult struct {
	Name   string `json:"name"`
	Pass   bool   `json:"pass"`
	Reason string `json:"reason"`
}

// Signal is pack/oracle input to the impact gate.
type Signal struct {
	Class      string // oracle class
	Pack       string
	Tags       []string
	Confirmed  bool
	Confidence float64
	Severity   string
	Target     string
	Param      string
	Reason     string
	// Generic, non-HTTP proof inputs. These let the challenger handle
	// business-logic and asynchronous-ingress findings without pretending
	// they must look like an HTTP injection oracle.
	HasEvidence bool
	HasRepro    bool
	// Optional exchanges for header/body proof
	Baseline *exchange.Exchange
	Probe    *exchange.Exchange
	// CORS-specific
	PreflightACAO string
	PreflightACAC bool
	ResponseACAO  string
	ResponseACAC  bool
	// Redirect-specific
	Location         string
	FormReflectsEvil bool
	ExternalAccepted bool
	// Authz
	StatusA, StatusB int
	BodySensitive    bool
}

// Decision is the gate outcome for promotion.
type Decision struct {
	AllowCandidate bool         `json:"allow_candidate"`
	Impact         impact.Class `json:"impact"`
	Severity       string       `json:"severity"`
	Confidence     float64      `json:"confidence"`
	Gates          []GateResult `json:"gates"`
	Reason         string       `json:"reason"`
	Fingerprint    string       `json:"fingerprint"`
	EvidenceIDs    []string     `json:"evidence_ids,omitempty"`
}

// Evaluate applies impact-first gates. Default deny for recon/incomplete.
func Evaluate(s Signal) Decision {
	explicitImpact := impact.ParseTag(s.Tags)
	d := Decision{
		Impact:     impact.FromOracle(s.Class, append(s.Tags, s.Pack), s.Confirmed),
		Severity:   s.Severity,
		Confidence: s.Confidence,
	}
	// Class-specific gate suites
	switch {
	case s.Class == "business_logic" || (s.Class == "" && explicitImpact.Reportable()):
		d.Impact = explicitImpact
		d.Gates = genericImpactGates(s, explicitImpact)
	case strings.Contains(s.Pack, "graphql") || s.Class == "graphql":
		d.Gates = graphqlGates(s)
		d.Impact = impact.Recon
	case s.Class == "oauth" || s.Class == "redirect" || strings.Contains(s.Pack, "oauth"):
		d.Gates = redirectGates(s)
		if allPass(d.Gates) {
			d.Impact = impact.Phishing
		} else {
			d.Impact = impact.None
		}
	case strings.Contains(strings.Join(s.Tags, ","), "cors") || s.Class == "cors":
		d.Gates = corsGates(s)
		if allPass(d.Gates) {
			d.Impact = impact.UnauthRead
		} else {
			d.Impact = impact.None
		}
	case s.Class == "bola" || s.Class == "missing_auth":
		d.Gates = authzGates(s)
	case s.Class == "reflect" || s.Class == "reflect_ctx":
		d.Gates = xssGates(s)
	case s.Class == "boolean" || s.Class == "error" || s.Class == "time":
		if strings.Contains(s.Pack, "sqli") || strings.Contains(strings.Join(s.Tags, ","), "sqli") {
			d.Gates = sqliGates(s)
		} else if strings.Contains(s.Pack, "cmd") {
			d.Gates = rceGates(s)
		} else {
			d.Gates = []GateResult{{Name: "class_known", Pass: s.Confirmed, Reason: "generic confirm required"}}
		}
	case s.Class == "eval" || s.Class == "file" || s.Class == "metadata" || s.Class == "oob" || s.Class == "php_b64":
		d.Gates = highImpactGates(s)
	case s.Class == "mass_assign" || s.Class == "jwt" || s.Class == "ropc" || hasTag(s.Tags, "ropc"):
		d.Gates = []GateResult{{Name: "confirmed", Pass: s.Confirmed || s.Confidence >= 0.75, Reason: "auth impact requires high confidence"}}
		if hasTag(s.Tags, "ropc") || s.Class == "ropc" {
			d.Impact = impact.AuthBypass
		}
	default:
		d.Gates = []GateResult{{Name: "default_deny", Pass: false, Reason: "unknown class — no auto impact"}}
		d.Impact = impact.None
	}

	// Global: WAF-only never candidates
	if s.Class == "waf" || strings.Contains(strings.ToLower(s.Reason), "waf") && !s.Confirmed {
		d.Gates = append(d.Gates, GateResult{Name: "not_waf_noise", Pass: false, Reason: "WAF block without confirmed oracle"})
	}

	// Confidence floor
	if s.Confidence < d.Impact.MinConfidence() && d.Impact.Reportable() {
		d.Gates = append(d.Gates, GateResult{
			Name: "confidence_floor", Pass: false,
			Reason: "confidence below impact minimum",
		})
	}

	// Confirmed required for most reportable impacts
	if d.Impact.Reportable() && !s.Confirmed && d.Impact != impact.Phishing {
		// phishing can be form-reflect candidate if gates pass
		if d.Impact != impact.Recon {
			// require confirmed for injection classes
			if strings.HasPrefix(s.Pack, "inject.") && s.Class != "reflect_ctx" {
				d.Gates = append(d.Gates, GateResult{Name: "confirmed", Pass: s.Confirmed, Reason: "injection requires confirmed oracle"})
			}
		}
	}

	d.AllowCandidate = allPass(d.Gates) && d.Impact.Reportable()
	d.Severity = impact.ClampSeverity(d.Severity, d.Impact)
	if d.Severity == "" {
		d.Severity = d.Impact.MaxSeverity()
	}
	d.Fingerprint = Fingerprint(string(d.Impact), s.Target, s.Param, s.Class)
	if d.AllowCandidate {
		d.Reason = "impact gates passed: " + string(d.Impact)
	} else {
		d.Reason = failReason(d.Gates)
		if d.Reason == "" {
			d.Reason = "impact not reportable (" + string(d.Impact) + ")"
		}
	}
	return d
}

// genericImpactGates covers evidence-backed findings whose exploit path does
// not fit an HTTP response oracle, such as queue consumers, email ingestion,
// scheduled jobs, and source-to-sink business-logic authorization failures.
// It only admits an explicitly classified, reproducible candidate; concrete
// live proof and any required human approval remain separate validation gates.
func genericImpactGates(s Signal, explicit impact.Class) []GateResult {
	return []GateResult{
		{Name: "explicit_impact", Pass: explicit.Reportable(), Reason: "generic findings require an explicit reportable impact tag"},
		{Name: "confirmed", Pass: s.Confirmed, Reason: "generic findings require a confirmed signal"},
		{Name: "evidence_attached", Pass: s.HasEvidence, Reason: "attach at least one durable evidence artifact"},
		{Name: "machine_repro", Pass: s.HasRepro, Reason: "provide deterministic reproduction instructions or a machine repro"},
	}
}

func graphqlGates(s Signal) []GateResult {
	// Schema enum / verbose errors alone = recon, never reportable candidate
	return []GateResult{{
		Name:   "graphql_data_access",
		Pass:   false,
		Reason: "GraphQL schema/error leakage is recon-only unless unauthenticated sensitive data is returned (not demonstrated)",
	}}
}

func corsGates(s Signal) []GateResult {
	acao := s.ResponseACAO
	if acao == "" && s.Probe != nil {
		acao = s.Probe.Header("Access-Control-Allow-Origin")
	}
	acac := s.ResponseACAC
	if s.Probe != nil {
		acac = acac || strings.EqualFold(s.Probe.Header("Access-Control-Allow-Credentials"), "true")
	}
	// Preflight-only fails
	preOnly := s.PreflightACAO != "" && acao == ""
	credentialed := acac && acao != "*" && s.PreflightACAC && s.PreflightACAO != "*"
	meaningful := s.BodySensitive
	return []GateResult{
		{Name: "cors_response_acao", Pass: acao != "" && acao != "null" || acao == "*", Reason: "ACAO must appear on data response, not only OPTIONS preflight"},
		{Name: "cors_not_preflight_only", Pass: !preOnly, Reason: "preflight-only CORS is not exploitable for data theft"},
		{Name: "cors_credentials_pair", Pass: credentialed, Reason: "credentialed cross-origin reads require reflected ACAO and ACAC on preflight and data response"},
		{Name: "cors_meaningful_data", Pass: meaningful, Reason: "response must contain successful non-error data, not an empty/error/typename probe"},
	}
}

func redirectGates(s Signal) []GateResult {
	loc := s.Location
	if loc == "" && s.Probe != nil {
		loc = s.Probe.Header("Location")
	}
	externalLoc := LocationExternalGeneric(loc, s.Target)
	return []GateResult{
		{Name: "external_location", Pass: externalLoc, Reason: "candidate requires an observed external HTTP Location; reflection/form propagation remains an observation"},
		{Name: "not_same_site_only", Pass: externalLoc, Reason: "redirect must leave the trusted host in the observed response"},
	}
}

func authzGates(s Signal) []GateResult {
	independentReplay := s.Confirmed && s.HasEvidence && s.HasRepro && hasTag(s.Tags, "independent_replay") && hasTag(s.Tags, "proof:proven")
	return []GateResult{
		{Name: "dual_status_signal", Pass: s.StatusA > 0 && s.StatusB > 0 || independentReplay, Reason: "need both identity responses or a durable independently repeated differential"},
		{Name: "confirmed_or_missing_auth", Pass: s.Confirmed || s.Class == "missing_auth" || s.Class == "bola", Reason: "authz class required"},
		{Name: "confidence", Pass: s.Confidence >= 0.7, Reason: "authz confidence floor 0.7"},
	}
}

func xssGates(s Signal) []GateResult {
	ctxOK := s.Class == "reflect_ctx" || s.Confirmed
	return []GateResult{
		{Name: "executable_context", Pass: ctxOK, Reason: "plain reflection is not XSS impact; need context breakout"},
		{Name: "confidence", Pass: s.Confidence >= 0.75, Reason: "XSS confidence floor"},
	}
}

func sqliGates(s Signal) []GateResult {
	ok := s.Confirmed || s.Class == "boolean" || (s.Class == "time" && s.Confirmed) || (s.Class == "error" && s.Confidence >= 0.8)
	return []GateResult{
		{Name: "sqli_oracle", Pass: ok, Reason: "need boolean/time confirm or strong error fingerprint"},
		{Name: "not_waf", Pass: s.Class != "waf", Reason: "WAF response is not SQLi"},
	}
}

func rceGates(s Signal) []GateResult {
	return []GateResult{
		{Name: "rce_confirm", Pass: s.Confirmed && (s.Class == "time" || s.Class == "oob" || s.Class == "eval"), Reason: "RCE requires time/OOB/eval confirm"},
	}
}

func highImpactGates(s Signal) []GateResult {
	return []GateResult{
		{Name: "confirmed_high", Pass: s.Confirmed && s.Confidence >= 0.75, Reason: "high-impact classes require confirmed oracle"},
	}
}

// LocationExternalGeneric is program-agnostic host compare.
func LocationExternalGeneric(loc, target string) bool {
	if loc == "" {
		return false
	}
	if strings.HasPrefix(loc, "//") {
		return true
	}
	u, err := url.Parse(loc)
	if err != nil || u.Scheme == "" {
		// relative → not external
		return false
	}
	tu, err := url.Parse(target)
	if err != nil {
		return u.Host != ""
	}
	return u.Hostname() != "" && !strings.EqualFold(u.Hostname(), tu.Hostname())
}

func allPass(gs []GateResult) bool {
	if len(gs) == 0 {
		return false
	}
	for _, g := range gs {
		if !g.Pass {
			return false
		}
	}
	return true
}

func failReason(gs []GateResult) string {
	var parts []string
	for _, g := range gs {
		if !g.Pass {
			parts = append(parts, g.Name+": "+g.Reason)
		}
	}
	return strings.Join(parts, "; ")
}
