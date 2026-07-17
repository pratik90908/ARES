package research

import "testing"

func TestPlanPivotsDocsToSourceAndAsyncIngress(t *testing.T) {
	hyps := Plan(Signal{
		Source: "browser", Type: "page", Target: "https://test.example.gov/docs/internal/email",
		Value: "Amazon SES Lambda checks From address and submitter group", Confidence: 0.9,
		Links: []string{"https://github.com/example/service/tree/main/email-incoming"},
	}, true, nil)
	want := map[string]bool{"source_deployment": false, "async_ingress": false, "trust_boundary": false}
	for _, h := range hyps {
		if _, ok := want[h.Kind]; ok {
			want[h.Kind] = true
		}
	}
	for kind, found := range want {
		if !found {
			t.Fatalf("missing %s in %#v", kind, hyps)
		}
	}
	if hyps[0].Kind != "async_ingress" && hyps[0].Kind != "source_deployment" {
		t.Fatalf("unexpected top hypothesis: %#v", hyps[0])
	}
}

func TestPlanSuppressesExhaustedHypothesis(t *testing.T) {
	s := Signal{Source: "browser", Type: "page", Target: "https://app.example/admin", Value: "administration auth", Confidence: 0.9}
	hyps := Plan(s, false, []Coverage{{Surface: "authorization", Target: s.Target, Technique: "trust_boundary", State: "exhausted", Value: 90}})
	for _, h := range hyps {
		if h.Kind == "trust_boundary" {
			t.Fatalf("exhausted hypothesis was replanned: %#v", h)
		}
	}
}

func TestProofPlanIsImpactSpecific(t *testing.T) {
	if len(ProofPlan("async_ingress")) < 4 || ProofPlan("async_ingress")[0] == ProofPlan("object_authorization")[0] {
		t.Fatal("proof plans should be concrete and class-specific")
	}
}

func TestPlanDoesNotTreatOperatorLanguageOrGenericHomepageWordsAsEvidence(t *testing.T) {
	for _, signal := range []Signal{
		{Source: "seed", Type: "target", Target: "https://example.com", Value: "authorized low-rate assessment", Confidence: .6},
		{Source: "browser", Type: "page", Target: "https://example.com", Value: "email role", Confidence: .8},
	} {
		for _, h := range Plan(signal, false, nil) {
			if h.Kind == "trust_boundary" || h.Kind == "async_ingress" {
				t.Fatalf("weak generic text produced %s: %#v", h.Kind, h)
			}
		}
	}
}

func TestPlanDoesNotTreatDocumentationVocabularyAsLiveBoundary(t *testing.T) {
	plans := Plan(Signal{
		Source: "browser", Type: "page", Target: "https://developer.example.com/api/rest/",
		Value: "email webhook credential role graphql", Confidence: 0.9,
	}, false, nil)
	for _, plan := range plans {
		if plan.Kind == "async_ingress" || plan.Kind == "trust_boundary" || plan.Kind == "object_authorization" || plan.Kind == "protocol_surface" {
			t.Fatalf("documentation vocabulary created speculative hypothesis: %#v", plan)
		}
	}
}

func TestPlanUsesExactObservedBoundary(t *testing.T) {
	plans := Plan(Signal{Source: "js.analyze", Type: "endpoint", Target: "https://api.example.com/webhooks/incoming", Value: "/webhooks/incoming", Confidence: 1}, false, nil)
	found := false
	for _, plan := range plans {
		found = found || plan.Kind == "async_ingress"
	}
	if !found {
		t.Fatalf("exact webhook endpoint should create async hypothesis: %#v", plans)
	}
}
