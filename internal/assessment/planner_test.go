package assessment

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pratik90908/ARES/internal/model"
)

func TestPlanMissionsUsesObservedSlots(t *testing.T) {
	missions := PlanMissions("https://example.com/api/fetch?url=https://example.com", "GET", "")
	seenSSRF := false
	for _, m := range missions {
		if m.Pack == "inject.ssrf" && m.Param == "url" && m.Where == "query" {
			seenSSRF = true
		}
		if len(m.Pack) > 7 && m.Pack[:7] == "inject." && m.Param == "" {
			t.Fatalf("injection mission invented an empty slot: %#v", m)
		}
	}
	if !seenSSRF {
		t.Fatalf("expected fitted SSRF mission, got %#v", missions)
	}
}

func TestPlanMissionsDoesNotCorsSprayGenericPages(t *testing.T) {
	for _, m := range PlanMissions("https://example.com/about", "GET", "") {
		if m.Pack == "live.cors" {
			t.Fatalf("generic page received CORS mission: %#v", m)
		}
	}
	found := false
	for _, m := range PlanMissions("https://example.com/api/account", "GET", "") {
		found = found || m.Pack == "live.cors"
	}
	if !found {
		t.Fatal("API surface should retain CORS mission")
	}
}

func TestPlanMissionsSeparatesLoginRedirectsFromOAuth(t *testing.T) {
	login := PlanMissions("https://example.com/login?returnUri=%2Fhome", "GET", "")
	foundRedirect := false
	for _, m := range login {
		foundRedirect = foundRedirect || (m.Pack == "live.redirect" && m.Param == "returnUri")
		if m.Pack == "auth.oauth" {
			t.Fatalf("plain login URL received an OAuth mission: %#v", login)
		}
	}
	if !foundRedirect {
		t.Fatalf("observed login redirect parameter was not validated: %#v", login)
	}

	oauth := PlanMissions("https://example.com/oauth/authorize?client_id=x&redirect_uri=https%3A%2F%2Fclient.example%2Fcb", "GET", "")
	foundOAuth := false
	for _, m := range oauth {
		foundOAuth = foundOAuth || m.Pack == "auth.oauth"
	}
	if !foundOAuth {
		t.Fatalf("OAuth surface lost its OAuth mission: %#v", oauth)
	}
}

func TestNavigationFrontierPrefersSecurityRelevantShapes(t *testing.T) {
	links := []string{
		"https://example.com/us/legal", "https://example.com/us/about", "https://example.com/us/privacy",
		"https://example.com/api/orders?id=1", "https://example.com/oauth/authorize?client_id=x",
		"https://example.com/search?q=x", "https://example.com/assets/app.js",
	}
	got := selectNavigationFrontier(links, "https://example.com/", 3)
	joined := strings.Join(got, " ")
	for _, want := range []string{"/oauth/authorize", "/search"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing high-value navigation %s in %#v", want, got)
		}
	}
	if strings.Contains(joined, "/api/orders") {
		t.Fatalf("API URL was promoted to browser navigation: %#v", got)
	}
}

func TestNavigationFrontierUsesResponseSemantics(t *testing.T) {
	links := []string{
		"https://example.com/account",
		"https://example.com/api/catalog",
		"https://example.com/export",
		"https://example.com/feed.json",
	}
	requests := []BrowserRequest{
		{URL: links[0], Method: "GET", ResourceType: "Document", ResourceClass: ResourceDocument, MIMEType: "text/html", Destination: "document"},
		{URL: links[1], Method: "GET", ResourceType: "Fetch", ResourceClass: ResourceAPI, MIMEType: "application/json", Destination: "empty", Initiator: "script app.js:1"},
		{URL: links[2], Method: "GET", ResourceType: "Document", ResourceClass: ResourceDocument, MIMEType: "application/octet-stream", Destination: "document", ResponseHeaders: map[string]string{"content-disposition": `attachment; filename="report.csv"`}},
	}
	got := selectNavigationFrontier(links, "https://example.com/", 10, requests)
	if len(got) != 1 || got[0] != links[0] {
		t.Fatalf("document admission ignored response semantics: %#v", got)
	}
}

func TestMissionPlanningRequiresObservedSemantics(t *testing.T) {
	if shouldPlanMissions("https://example.com/products", "GET", "") {
		t.Fatal("generic marketing page should not become an attack candidate")
	}
	if !shouldPlanMissions("https://example.com/fetch?url=https://example.net", "GET", "") {
		t.Fatal("observed URL input should become an attack candidate")
	}
	if !shouldPlanMissions("https://example.com/execute?cmd=status", "GET", "") {
		t.Fatal("observed execution input should become an attack candidate")
	}
	if shouldPlanMissions("https://example.com/api/account", "GET", "") {
		t.Fatal("an API-looking documentation link without inputs should be mapped before attacks")
	}
	if !shouldPlanMissions("https://example.com/api/orders/123", "GET", "") {
		t.Fatal("observed object-like API path should become an attack candidate")
	}
	apiM := PlanMissions("https://example.com/api/item?id=1&url=https://example.net&q=x", "GET", "")
	if got := len(apiM); got > 10 {
		t.Fatalf("API mission cap exceeded: %d", got)
	}
	// Diversity: expect inject present, not auth-only
	classes := map[string]bool{}
	for _, m := range apiM {
		if strings.HasPrefix(m.Pack, "inject.") {
			classes["inject"] = true
		}
		if strings.HasPrefix(m.Pack, "authz.") {
			classes["authz"] = true
		}
		if strings.HasPrefix(m.Pack, "live.") {
			classes["live"] = true
		}
	}
	if !classes["inject"] {
		t.Fatalf("API plan missing inject missions: %#v", apiM)
	}
}

func TestPlanMissionsDiverseAcrossCapabilities(t *testing.T) {
	// Rich API URL should not collapse to a single capability class
	missions := PlanMissions("https://example.com/api/v2/orders/123?id=1&url=https://x&q=hi", "GET", "")
	seen := map[string]int{}
	for _, m := range missions {
		switch {
		case strings.HasPrefix(m.Pack, "inject."):
			seen["inject"]++
		case strings.HasPrefix(m.Pack, "authz."):
			seen["authz"]++
		case strings.HasPrefix(m.Pack, "live."):
			seen["live"]++
		case strings.HasPrefix(m.Pack, "auth."):
			seen["auth"]++
		}
	}
	if seen["inject"] < 1 {
		t.Fatalf("expected inject diversity, got %#v from %#v", seen, missions)
	}
	if seen["authz"] < 1 && seen["live"] < 1 {
		t.Fatalf("expected authz or live alongside inject, got %#v from %#v", seen, missions)
	}
}

func TestAssessmentTaskDedupUsesRequestShape(t *testing.T) {
	a := model.AssessmentTask{Kind: "browser", Target: "https://example.com/search?q=one&tag=a"}
	b := model.AssessmentTask{Kind: "browser", Target: "https://example.com/search?tag=b&q=two"}
	if assessmentTaskDedup(a) != assessmentTaskDedup(b) {
		t.Fatal("equivalent request shapes should deduplicate")
	}
	c := model.AssessmentTask{Kind: "browser", Target: "https://example.com/search?q=one&other=a"}
	if assessmentTaskDedup(a) == assessmentTaskDedup(c) {
		t.Fatal("different parameter sets should remain distinct")
	}
	pathA := model.AssessmentTask{Kind: "attack", Target: "https://example.com/circulars/33687", PayloadJSON: `{"pack":"inject.sqli","target":"https://example.com/circulars/33687","method":"GET","param":"33687","where":"path"}`}
	pathB := model.AssessmentTask{Kind: "attack", Target: "https://example.com/circulars/33700", PayloadJSON: `{"pack":"inject.sqli","target":"https://example.com/circulars/33700","method":"GET","param":"33700","where":"path"}`}
	if assessmentTaskDedup(pathA) != assessmentTaskDedup(pathB) {
		t.Fatal("numeric path variants should deduplicate to one endpoint mission")
	}
}

func TestOpenAPIRequestsPreserveMethodAndObservedParameters(t *testing.T) {
	p := filepath.Join(t.TempDir(), "openapi.yaml")
	doc := `openapi: 3.0.0
servers:
  - url: https://example.com/api
paths:
  /orders/{id}:
    patch:
      parameters:
        - {name: id, in: path}
        - {name: notify_url, in: query}
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                role: {type: string}
`
	if err := os.WriteFile(p, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	reqs := openAPIRequests(p, "https://example.com")
	found := false
	for _, r := range reqs {
		if r.Method == "PATCH" && strings.Contains(r.URL, "/api/orders/1") && strings.Contains(r.URL, "notify_url=") && strings.Contains(r.Body, `"role"`) {
			found = true
		}
	}
	if !found {
		t.Fatalf("OpenAPI request shape was lost: %#v", reqs)
	}
}
