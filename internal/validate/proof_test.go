package validate

import (
	"testing"

	"github.com/pratik90908/ARES/internal/impact"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/repro"
)

func TestSSRFReflectionNotProven(t *testing.T) {
	f := model.Finding{
		ID: "find_ssrf_fp", Title: "SSRF metadata via sign_in",
		Severity: "high", Status: "candidate", Asset: "https://app.example/sign_in",
		Description: "payload echo of 169.254.169.254/meta-data in 302 HTML body — reflection FP",
		Tags:        []string{"metadata", "ssrf", "pack:inject.ssrf", "impact:ssrf_internal", "confirmed"},
		Confidence:  0.9,
		Reproduction: repro.Attach("steps", repro.Spec{
			Pack: "inject.ssrf", Target: "https://app.example/sign_in", Param: "url", Class: "metadata",
		}),
	}
	p := EvaluateProof(f, &LiveFacts{LiveRan: true, PayloadEcho: true, Reconfirmed: false})
	if p.Proven {
		t.Fatalf("SSRF payload echo must not prove: %#v", p)
	}
	if p.CanValidate {
		t.Fatalf("must not validate FP")
	}
	assertGap(t, p, "internal_content")
}

func TestSSRFInternalContentLiveProves(t *testing.T) {
	f := model.Finding{
		ID: "find_ssrf_ok", Title: "SSRF cloud metadata",
		Severity: "high", Status: "needs_human", Asset: "https://app.example/fetch",
		Description: "server returned AMI id from metadata service",
		Tags:        []string{"metadata", "ssrf", "pack:inject.ssrf", "impact:ssrf_internal", "confirmed"},
		Confidence:  0.92,
		Reproduction: repro.Attach("steps", repro.Spec{
			Pack: "inject.ssrf", Target: "https://app.example/fetch", Param: "url", Class: "metadata",
		}),
	}
	facts := &LiveFacts{
		LiveRan: true, Reconfirmed: true, InternalContent: true, ProveCode: "inject_reconfirmed",
	}
	p := EvaluateProof(f, facts)
	if !p.Proven {
		t.Fatalf("expected proven SSRF: gaps=%v summary=%s", p.Gaps, p.Summary)
	}
	if p.CanValidate {
		t.Fatalf("SSRF needs human approve before validate")
	}
	if !p.NeedsHuman {
		t.Fatal("expected needs_human")
	}
}

func TestXSSPlainReflectNotProven(t *testing.T) {
	f := model.Finding{
		ID: "find_xss_weak", Title: "reflected input",
		Severity: "medium", Status: "candidate", Asset: "https://app.example/s",
		Description: "q reflected in HTML text node",
		Tags:        []string{"reflect", "pack:inject.xss", "impact:unauth_read"},
		Confidence:  0.7,
		Reproduction: repro.Attach("x", repro.Spec{
			Pack: "inject.xss", Target: "https://app.example/s", Param: "q", Class: "reflect",
		}),
	}
	p := EvaluateProof(f, &LiveFacts{LiveRan: true, Reconfirmed: true})
	if p.Proven {
		t.Fatalf("plain reflect must not prove XSS impact: %#v", p)
	}
	assertGap(t, p, "executable_context")
}

func TestXSSReflectCtxLiveProvesAndCanValidate(t *testing.T) {
	f := model.Finding{
		ID: "find_xss_ok", Title: "XSS context breakout",
		Severity: "medium", Status: "candidate", Asset: "https://app.example/s",
		Description: "breakout into script context",
		Tags:        []string{"reflect_ctx", "pack:inject.xss", "impact:unauth_read", "confirmed"},
		Confidence:  0.9,
		Reproduction: repro.Attach("x", repro.Spec{
			Pack: "inject.xss", Target: "https://app.example/s", Param: "q", Class: "reflect_ctx",
		}),
	}
	p := EvaluateProof(f, &LiveFacts{LiveRan: true, Reconfirmed: true, ReflectCtx: true, ProveCode: "inject_reconfirmed"})
	if !p.Proven {
		t.Fatalf("expected proven XSS: %v", p.Gaps)
	}
	if !p.CanValidate {
		t.Fatalf("unauth_read XSS fully proven should can_validate: %#v", p)
	}
}

func TestSQLiNeedsLiveDifferential(t *testing.T) {
	f := model.Finding{
		ID: "find_sqli", Title: "boolean SQLi",
		Severity: "high", Status: "candidate", Asset: "https://app.example/item",
		Description: "boolean differential on id",
		Tags:        []string{"boolean", "sqli", "pack:inject.sqli", "impact:unauth_read", "confirmed"},
		Confidence:  0.9,
		Reproduction: repro.Attach("x", repro.Spec{
			Pack: "inject.sqli", Target: "https://app.example/item", Param: "id", Class: "boolean",
		}),
	}
	// without live — not proven
	p := EvaluateProof(f, nil)
	if p.Proven {
		t.Fatal("SQLi without live retest must not be proven")
	}
	assertGap(t, p, "live_retest")

	p2 := EvaluateProof(f, &LiveFacts{LiveRan: true, Reconfirmed: true, BooleanDiff: true})
	if !p2.Proven {
		t.Fatalf("SQLi with live boolean should prove: %v", p2.Gaps)
	}
}

func TestBOLARequiresDualAndCrossAccess(t *testing.T) {
	f := model.Finding{
		ID: "find_bola", Title: "BOLA projects",
		Severity: "high", Status: "needs_human", Asset: "https://api.example/v2/projects/1",
		Description: "possible IDOR",
		Tags:        []string{"bola", "pack:authz.bola", "impact:object_authz"},
		Confidence:  0.8,
		Reproduction: repro.Attach("x", repro.Spec{
			Pack: "authz.bola", Target: "https://api.example/v2/projects/1",
			IdentityA: "a", IdentityB: "b", Object: "1",
		}),
	}
	p := EvaluateProof(f, &LiveFacts{LiveRan: true, DualSession: true}) // no cross access
	if p.Proven {
		t.Fatal("BOLA without cross_access must not prove")
	}
	assertGap(t, p, "cross_access")

	p2 := EvaluateProof(f, &LiveFacts{
		LiveRan: true, Reconfirmed: true, DualSession: true, CrossAccess: true, ProveCode: "authz_reconfirmed",
	})
	if !p2.Proven {
		t.Fatalf("BOLA with dual+cross should prove: %v", p2.Gaps)
	}
	if p2.CanValidate {
		t.Fatal("BOLA needs human")
	}
}

func TestRedirectFormReflectNotProven(t *testing.T) {
	f := model.Finding{
		ID: "find_redir", Title: "open redirect",
		Severity: "medium", Status: "candidate", Asset: "https://app.example/login",
		Description: "evil URL reflected in form returnUri field",
		Tags:        []string{"oauth", "redirect", "pack:auth.oauth", "impact:phishing", "confirmed"},
		Confidence:  0.85,
		Reproduction: repro.Attach("x", repro.Spec{
			Pack: "auth.oauth", Target: "https://app.example/login", Param: "returnUri",
		}),
	}
	p := EvaluateProof(f, &LiveFacts{LiveRan: true, Reconfirmed: false, ProveCode: "redirect_no_external_exit"})
	if p.Proven {
		t.Fatal("form reflect without Location exit must not prove phishing")
	}
	assertGap(t, p, "external_location")

	p2 := EvaluateProof(f, &LiveFacts{LiveRan: true, Reconfirmed: true, ExternalLoc: true, ProveCode: "redirect_location_external"})
	if !p2.Proven {
		t.Fatalf("external Location should prove: %v", p2.Gaps)
	}
}

func TestChallengeNeverAutoValidates(t *testing.T) {
	f := model.Finding{
		ID: "find_xss", Title: "XSS", Severity: "medium", Status: "candidate",
		Asset:       "https://app.example/s",
		Description: "reflect_ctx breakout",
		Tags:        []string{"reflect_ctx", "pack:inject.xss", "confirmed"},
		Confidence:  0.95,
	}
	v := ChallengeFinding(f)
	if v.NewStatus == "validated" {
		t.Fatalf("challenge must never auto-validate: %#v", v)
	}
	if v.Verdict == "pass" && v.NewStatus == "validated" {
		t.Fatal("pass+validated forbidden")
	}
}

func TestSourceReviewedBusinessLogicProofDoesNotRequireUnsafeLiveSink(t *testing.T) {
	f := model.Finding{
		ID: "find_source", Title: "Email sender authorization bypass",
		Severity: "high", Status: "needs_human", Asset: "mail@example.gov",
		Description:  "Exact deployed handler ignores sender authentication before a publication sink.",
		Impact:       "An unauthenticated sender can publish as an approved user.",
		Reproduction: "Run the exact-handler regression with failed authentication verdicts.",
		EvidenceIDs:  []string{"ev_source", "ev_deployment", "ev_test"},
		Tags: []string{
			"business_logic", "source_review", "source_to_sink", "exact_handler_test",
			"live_ingress_corroborated", "confirmed", "impact:auth_bypass",
		},
		Confidence: 0.96,
	}
	p := EvaluateProof(f, nil)
	if !p.Proven {
		t.Fatalf("exact source proof should be technically proven: %v", p.Gaps)
	}
	if p.CanValidate {
		t.Fatal("high-blast-radius source proof must still require human approval")
	}
	if !p.NeedsHuman {
		t.Fatal("auth bypass should require human approval")
	}
}

func TestStatusAfterProof(t *testing.T) {
	p := ProofBundle{Impact: impact.UnauthRead, Proven: true, CanValidate: true}
	if StatusAfterProof("candidate", p) != "validated" {
		t.Fatal("expected validated")
	}
	p2 := ProofBundle{Impact: impact.SSRFInternal, Proven: true, CanValidate: false, NeedsHuman: true}
	if StatusAfterProof("candidate", p2) != "needs_human" {
		t.Fatal("expected needs_human")
	}
	p3 := ProofBundle{Impact: impact.Recon, Proven: false}
	if StatusAfterProof("candidate", p3) != "rejected" {
		t.Fatal("recon → rejected")
	}
}

func TestFactsFromProveMap(t *testing.T) {
	lf := FactsFromProveMap(map[string]any{
		"live": true, "prove": "redirect_location_external",
		"follow": map[string]any{"external": true},
	})
	if !lf.ExternalLoc || !lf.Reconfirmed {
		t.Fatalf("%#v", lf)
	}
	lf2 := FactsFromProveMap(map[string]any{
		"live": true, "prove": "inject_reconfirmed",
		"pack_result": map[string]any{"class": "boolean", "confirmed": true},
	})
	if !lf2.BooleanDiff || !lf2.Reconfirmed {
		t.Fatalf("%#v", lf2)
	}
}

func TestGraphQLNeverProven(t *testing.T) {
	f := model.Finding{
		ID: "find_gql", Title: "schema enum", Severity: "low",
		Asset:       "https://app.example/graphql",
		Description: "introspection",
		Tags:        []string{"graphql", "schema", "pack:inject.graphql"},
		Confidence:  0.9,
	}
	p := EvaluateProof(f, &LiveFacts{LiveRan: true, Reconfirmed: true})
	if p.Proven || p.CanValidate {
		t.Fatalf("graphql recon must not prove: %#v", p)
	}
}

func assertGap(t *testing.T, p ProofBundle, id string) {
	t.Helper()
	for _, g := range p.Gaps {
		if len(g) >= len(id) && g[:len(id)] == id {
			return
		}
	}
	// also check unmet checks
	for _, c := range p.Checks {
		if c.ID == id && !c.Met && c.Required {
			return
		}
	}
	t.Fatalf("expected gap %q in %#v gaps=%v", id, p.Checks, p.Gaps)
}
