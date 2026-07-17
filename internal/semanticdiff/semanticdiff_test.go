package semanticdiff

import "testing"

func TestCompareJSONIgnoresVolatileValues(t *testing.T) {
	a := `{"id":42,"email":"alice@example.test","request_id":"aaa","timestamp":"2026-01-01T00:00:00Z"}`
	b := `{"timestamp":"2026-01-02T00:00:00Z","request_id":"bbb","email":"alice@example.test","id":42}`
	d := Compare(a, "application/json", b, "application/json")
	if !d.Equivalent || d.SimilarityPct != 100 {
		t.Fatalf("volatile fields changed semantic equality: %#v", d)
	}
	if len(d.SharedIdentityFields) == 0 || len(d.SharedSensitiveFields) == 0 {
		t.Fatalf("expected identity and sensitive field evidence: %#v", d)
	}
}

func TestAuthorizationCrossIdentitySameObjectIsBOLA(t *testing.T) {
	v := CompareAuthorization(AuthorizationInput{
		Target: "https://api.example.test/invoices/42", StatusA: 200, StatusB: 200,
		BodyA: `{"id":42,"owner_id":7,"amount":1200}`, BodyB: `{"id":42,"owner_id":7,"amount":1200}`,
		ContentTypeA: "application/json", ContentTypeB: "application/json",
		IdentityA: "user_a", IdentityB: "user_b",
	})
	if !v.Interesting || v.Class != "bola" {
		t.Fatalf("expected semantic BOLA evidence: %#v", v)
	}
}

func TestAuthorizationDifferentTenantObjectsAreHealthy(t *testing.T) {
	v := CompareAuthorization(AuthorizationInput{
		Target: "https://api.example.test/account", StatusA: 200, StatusB: 200,
		BodyA:        `{"id":42,"owner_id":7,"email":"alice@example.test"}`,
		BodyB:        `{"id":84,"owner_id":9,"email":"bob@example.test"}`,
		ContentTypeA: "application/json", ContentTypeB: "application/json",
		IdentityA: "user_a", IdentityB: "user_b",
	})
	if v.Interesting || v.Class != "healthy" {
		t.Fatalf("per-tenant responses must not become BOLA: %#v", v)
	}
}

func TestAuthorizationDenialWithHTTP200IsHealthy(t *testing.T) {
	v := CompareAuthorization(AuthorizationInput{
		Target: "https://api.example.test/invoices/42", StatusA: 200, StatusB: 200,
		BodyA: `{"id":42,"amount":1200}`, BodyB: `{"error":"access denied"}`,
		ContentTypeA: "application/json", ContentTypeB: "application/json",
		IdentityA: "user_a", IdentityB: "user_b",
	})
	if v.Interesting || v.Class != "healthy" || !v.Semantic.DeniedB {
		t.Fatalf("semantic denial page should prove the boundary: %#v", v)
	}
}

func TestAuthorizationBodyDivergenceAloneIsNoise(t *testing.T) {
	v := CompareAuthorization(AuthorizationInput{
		Target: "https://api.example.test/search?q=x", StatusA: 200, StatusB: 200,
		BodyA:        `{"results":[{"name":"alpha"}],"page":1}`,
		BodyB:        `{"results":[{"name":"beta"}],"page":2}`,
		ContentTypeA: "application/json", ContentTypeB: "application/json",
		IdentityA: "user_a", IdentityB: "user_b",
	})
	if v.Interesting || v.Class != "noise" {
		t.Fatalf("body divergence alone is not authorization evidence: %#v", v)
	}
}

func TestAuthorizationGenericIdenticalSuccessIsNotEnough(t *testing.T) {
	v := CompareAuthorization(AuthorizationInput{
		Target: "https://api.example.test/jobs/42", StatusA: 200, StatusB: 200,
		BodyA: `{"ok":true}`, BodyB: `{"ok":true}`,
		ContentTypeA: "application/json", ContentTypeB: "application/json",
		IdentityA: "user_a", IdentityB: "user_b",
	})
	if v.Interesting {
		t.Fatalf("generic success acknowledgement is not BOLA proof: %#v", v)
	}
}

func TestAuthorizationRequiresDistinctContexts(t *testing.T) {
	v := CompareAuthorization(AuthorizationInput{
		Target: "https://api.example.test/invoices/42", StatusA: 200, StatusB: 200,
		BodyA:        `{"id":42,"email":"alice@example.test"}`,
		BodyB:        `{"id":42,"email":"alice@example.test"}`,
		ContentTypeA: "application/json", ContentTypeB: "application/json",
	})
	if v.Interesting {
		t.Fatalf("identical anonymous requests are not an authorization differential: %#v", v)
	}
}

func TestAuthorizationAnonymousSameSensitiveObjectIsMissingAuth(t *testing.T) {
	v := CompareAuthorization(AuthorizationInput{
		Target: "https://api.example.test/invoices?id=42", StatusA: 200, StatusB: 200,
		BodyA:        `{"id":42,"email":"alice@example.test","amount":1200}`,
		BodyB:        `{"id":42,"email":"alice@example.test","amount":1200}`,
		ContentTypeA: "application/json", ContentTypeB: "application/json",
		IdentityA: "user_a",
	})
	if !v.Interesting || v.Class != "missing_auth" {
		t.Fatalf("expected missing-auth evidence: %#v", v)
	}
}

func TestHTMLDenialDetection(t *testing.T) {
	d := Compare(`<main><h1>Invoice 42</h1><p>Amount 1200</p></main>`, "text/html", `<html><h1>Access denied</h1><p>Please sign in to continue.</p></html>`, "text/html")
	if !d.DeniedB {
		t.Fatalf("expected HTML denial marker: %#v", d)
	}
}
