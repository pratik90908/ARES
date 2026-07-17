package validate

import (
	"testing"

	"github.com/pratik90908/ARES/internal/impact"
	"github.com/pratik90908/ARES/internal/model"
)

func TestGraphQLNeverPromotes(t *testing.T) {
	d := Evaluate(Signal{
		Class: "graphql", Pack: "inject.graphql", Confirmed: true,
		Confidence: 0.9, Target: "https://app.example/graphql",
		Reason: "schema errors",
	})
	if d.AllowCandidate {
		t.Fatalf("graphql must not auto-candidate: %#v", d)
	}
	if d.Impact != impact.Recon {
		t.Fatalf("impact %s", d.Impact)
	}
}

func TestCORSPreflightOnlyRejects(t *testing.T) {
	d := Evaluate(Signal{
		Class: "cors", Pack: "manual", Tags: []string{"cors"},
		Confirmed: true, Confidence: 0.9,
		Target:        "https://app.example/api",
		PreflightACAO: "https://evil.example", PreflightACAC: true,
		ResponseACAO: "",
	})
	if d.AllowCandidate {
		t.Fatalf("preflight-only must fail: %#v", d)
	}
}

func TestCORSResponseACAOAllows(t *testing.T) {
	d := Evaluate(Signal{
		Class: "cors", Pack: "manual", Tags: []string{"cors"},
		Confirmed: true, Confidence: 0.9,
		Target:        "https://app.example/api",
		PreflightACAO: "https://evil.example", PreflightACAC: true,
		ResponseACAO: "https://evil.example", ResponseACAC: true, BodySensitive: true,
	})
	if !d.AllowCandidate {
		t.Fatalf("expected allow: %#v", d)
	}
	if d.Impact != impact.UnauthRead {
		t.Fatalf("impact %s", d.Impact)
	}
}

func TestCORSReadableErrorWithoutCredentialsRejects(t *testing.T) {
	d := Evaluate(Signal{
		Class: "cors", Pack: "manual", Tags: []string{"cors"},
		Confirmed: true, Confidence: 0.9, Target: "https://api.example/token",
		PreflightACAO: "*", ResponseACAO: "https://evil.example", BodySensitive: false,
	})
	if d.AllowCandidate {
		t.Fatalf("readable unauthenticated error is not credentialed data theft: %#v", d)
	}
}

func TestSQLiErrorUnconfirmedDenied(t *testing.T) {
	d := Evaluate(Signal{
		Class: "error", Pack: "inject.sqli", Tags: []string{"sqli"},
		Confirmed: false, Confidence: 0.55,
		Target: "https://app.example/item", Param: "id",
	})
	if d.AllowCandidate {
		t.Fatalf("weak error should not promote: %#v", d)
	}
}

func TestSQLiBooleanPromotes(t *testing.T) {
	d := Evaluate(Signal{
		Class: "boolean", Pack: "inject.sqli", Tags: []string{"sqli", "confirmed"},
		Confirmed: true, Confidence: 0.9,
		Target: "https://app.example/item", Param: "id",
		Severity: "high",
	})
	if !d.AllowCandidate {
		t.Fatalf("boolean SQLi should promote: %#v", d)
	}
	if d.Impact != impact.UnauthRead {
		t.Fatalf("impact %s", d.Impact)
	}
}

func TestXSSPlainReflectDenied(t *testing.T) {
	d := Evaluate(Signal{
		Class: "reflect", Pack: "inject.xss", Confirmed: false,
		Confidence: 0.7, Target: "https://app.example/s", Param: "q",
	})
	if d.AllowCandidate {
		t.Fatalf("plain reflect denied: %#v", d)
	}
}

func TestXSSContextPromotes(t *testing.T) {
	d := Evaluate(Signal{
		Class: "reflect_ctx", Pack: "inject.xss", Confirmed: true,
		Confidence: 0.9, Target: "https://app.example/s", Param: "q",
	})
	if !d.AllowCandidate {
		t.Fatalf("reflect_ctx should promote: %#v", d)
	}
}

func TestRedirectFormAcceptRemainsObservation(t *testing.T) {
	d := Evaluate(Signal{
		Class: "oauth", Pack: "auth.oauth", Tags: []string{"redirect"},
		Confirmed: true, Confidence: 0.8,
		Target: "https://app.example/signin", Param: "returnUri",
		ExternalAccepted: true, FormReflectsEvil: true,
	})
	if d.AllowCandidate {
		t.Fatalf("form propagation without an external Location must not candidate: %#v", d)
	}
}

func TestRedirectExternalLocationPromotes(t *testing.T) {
	d := Evaluate(Signal{
		Class: "oauth", Pack: "auth.oauth", Tags: []string{"redirect"},
		Confirmed: true, Confidence: 0.8,
		Target: "https://app.example/signin", Param: "returnUri",
		Location: "https://outside.example/continue",
	})
	if !d.AllowCandidate || d.Impact != impact.Phishing {
		t.Fatalf("external Location should candidate: %#v", d)
	}
}

func TestFingerprintTemplatesIDs(t *testing.T) {
	c := Fingerprint("phishing", "https://app.example/signin/42", "returnUri", "oauth")
	d := Fingerprint("phishing", "https://app.example/signin/99", "returnUri", "oauth")
	if c != d {
		t.Fatalf("id segments should template: %s vs %s", c, d)
	}
}

func TestChallengeRejectsReconFinding(t *testing.T) {
	f := model.Finding{
		ID: "find_test", Title: "GraphQL schema enumeration via verbose validation errors",
		Severity: "low", Status: "candidate", Asset: "https://app.example/graphql",
		Description: "validation errors disclose types and fields",
		Tags:        []string{"graphql", "schema", "pack:inject.graphql"},
		Confidence:  0.85,
	}
	v := ChallengeFinding(f)
	if v.Verdict != "reject" {
		t.Fatalf("want reject got %#v", v)
	}
}

func TestChallengeCORSPreflightDescription(t *testing.T) {
	f := model.Finding{
		ID: "find_cors", Title: "GraphQL OPTIONS CORS reflects arbitrary Origin with credentials (preflight only)",
		Severity: "low", Asset: "https://app.example/graphql",
		Description: "preflight only CORS; POST lacks ACAO",
		Tags:        []string{"cors", "graphql"},
		Confidence:  0.9,
	}
	v := ChallengeFinding(f)
	if v.Verdict != "reject" {
		t.Fatalf("want reject got %#v", v)
	}
}

func TestChallengeAcceptsEvidenceBackedBusinessLogicImpact(t *testing.T) {
	f := model.Finding{
		ID: "find_async", Title: "Email sender authorization bypass",
		Severity: "high", Status: "candidate", Asset: "mail@example.gov",
		Description:  "The queue consumer trusts an attacker-controlled From header.",
		Impact:       "An unauthenticated sender can publish content as an approved user.",
		Reproduction: "Run the exact-handler regression test.",
		EvidenceIDs:  []string{"ev_source", "ev_test"},
		Tags:         []string{"business_logic", "source_review", "confirmed", "impact:auth_bypass"},
		Confidence:   0.96,
	}
	v := ChallengeFinding(f)
	if v.Verdict != "needs_human" {
		t.Fatalf("want needs_human, got %#v", v)
	}
	if v.Impact != impact.AuthBypass {
		t.Fatalf("want auth_bypass, got %s", v.Impact)
	}
}

func TestChallengeRejectsGenericImpactWithoutEvidence(t *testing.T) {
	f := model.Finding{
		ID: "find_async_weak", Title: "Claimed async auth bypass",
		Severity: "high", Status: "candidate", Asset: "queue",
		Description: "Unproven claim.", Reproduction: "Run something.",
		Tags:       []string{"business_logic", "confirmed", "impact:auth_bypass"},
		Confidence: 0.96,
	}
	v := ChallengeFinding(f)
	if v.Verdict != "reject" {
		t.Fatalf("want reject without durable evidence, got %#v", v)
	}
}
