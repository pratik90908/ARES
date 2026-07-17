package candidate

import (
	"testing"

	"github.com/pratik90908/ARES/internal/operation"
)

func TestFromCapsuleAuthzAndSecrets(t *testing.T) {
	c := operation.Capsule{
		Summary: map[string]int{"authz_candidate": 1, "kind_secret_ref": 2},
		HighValueObservations: []operation.Observation{
			{Type: "secret_ref", Asset: "api_key=[REDACTED len=20]", Confidence: 0.7},
			{Type: "authz_differential", Asset: "https://app.example.com/api/me", Confidence: 0.85},
		},
	}
	got := FromCapsule("js.analyze", "https://app.example.com", c)
	if len(got) < 2 {
		t.Fatalf("expected candidates, got %#v", got)
	}
	// Deterministic dedup
	got2 := FromCapsule("js.analyze", "https://app.example.com", c)
	if len(got2) != len(got) {
		t.Fatal("dedup unstable")
	}
}

func TestNoBrandSpecificRules(t *testing.T) {
	// Ensure empty capsule yields nothing.
	if got := FromCapsule("host.probe", "https://example.com", operation.Capsule{Summary: map[string]int{}}); len(got) != 0 {
		t.Fatalf("unexpected %#v", got)
	}
}

func TestRawCORSHeadersAndErrorPagesNeverBecomeCandidates(t *testing.T) {
	c := operation.Capsule{
		Summary: map[string]int{"status_404": 1, "cors_wildcard": 1, "sensitive_config": 1},
		HighValueObservations: []operation.Observation{
			{Type: "cors_acao", Asset: "*", Confidence: 0.75},
			{Type: "config_sensitive_key", Asset: "https://example.com/missing", Confidence: 0.85},
		},
	}
	if got := FromCapsule("http.request", "https://example.com/missing", c); len(got) != 0 {
		t.Fatalf("unvalidated CORS/error-page signals became findings: %#v", got)
	}

	c.Summary = map[string]int{"status_200": 1, "cors_wildcard": 1}
	c.HighValueObservations = []operation.Observation{{Type: "cors_acao", Asset: "*", Confidence: 0.75}}
	if got := FromCapsule("http.request", "https://example.com/public.json", c); len(got) != 0 {
		t.Fatalf("public wildcard ACAO became a finding without credentialed-read proof: %#v", got)
	}
}
