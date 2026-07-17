package assessment

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pratik90908/ARES/internal/conductor"
	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/engine"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/graph"
	"github.com/pratik90908/ARES/internal/guard"
	"github.com/pratik90908/ARES/internal/identity"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/policy"
	"github.com/pratik90908/ARES/internal/scope"
	"github.com/pratik90908/ARES/internal/session"
)

func TestBrowserResourceClassification(t *testing.T) {
	tests := []struct {
		name string
		req  BrowserRequest
		want ResourceClass
	}{
		{"document", BrowserRequest{URL: "https://example.test/", ResourceType: "Document", MIMEType: "text/html"}, ResourceDocument},
		{"api", BrowserRequest{URL: "https://example.test/data", ResourceType: "Fetch", MIMEType: "application/json"}, ResourceAPI},
		{"graphql", BrowserRequest{URL: "https://example.test/graphql", ResourceType: "XHR", GraphQLOperation: "GetOrder"}, ResourceGraphQL},
		{"websocket", BrowserRequest{URL: "wss://example.test/ws", ResourceType: "WebSocket"}, ResourceWebSocket},
		{"font without extension", BrowserRequest{URL: "https://example.test/wss/fonts?family=x", ResourceType: "Font", MIMEType: "font/woff2"}, ResourceStatic},
		{"mime static", BrowserRequest{URL: "https://example.test/content", ResourceType: "Other", MIMEType: "text/css"}, ResourceStatic},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := classifyBrowserRequest(tt.req); got != tt.want {
				t.Fatalf("classify=%q want=%q", got, tt.want)
			}
		})
	}
}

func TestBrowserObservationSchedulesOnlyValidResourceActions(t *testing.T) {
	ctx := context.Background()
	db, err := database.Open(filepath.Join(t.TempDir(), "observations.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_obs", Target: "https://example.test/"}); err != nil {
		t.Fatal(err)
	}
	sc := scope.Manifest{Version: 1, AllowedDomains: []string{"example.test"}, AllowedPorts: []int{443}, AllowedPaths: []string{"/*"}, MaxRequestRate: 100, MaxConcurrency: 2}
	pol := policy.Policy{Version: 1, AllowedRisks: []model.Risk{model.RiskSafe}}
	e := &Engine{Core: &engine.Engine{Scope: sc, Policy: pol}, DB: db, Graph: graph.New(db)}
	cfg := DefaultConfig()
	task := model.AssessmentTask{ID: "task_browser", AssessmentID: "assess_obs", Kind: "browser"}
	page := BrowserResult{URL: "https://example.test/dashboard", Mode: "cdp", DOMHash: "dom-1"}

	e.ingestBrowserRequest(ctx, task, page, BrowserRequest{URL: "https://example.test/wss/fonts?family=x", Method: "GET", ResourceType: "Font", MIMEType: "font/woff2"}, Context{}, cfg)
	e.ingestBrowserRequest(ctx, task, page, BrowserRequest{URL: "https://example.test/api/orders?id=1", Method: "GET", ResourceType: "Fetch", MIMEType: "application/json", Identity: "id_a"}, Context{}, cfg)
	e.ingestBrowserRequest(ctx, task, page, BrowserRequest{URL: "https://example.test/api/orders", Method: "POST", PostData: `{"name":"x"}`, ResourceType: "XHR", MIMEType: "application/json", Identity: "id_a"}, Context{}, cfg)
	e.enqueueMapped(ctx, "assess_obs", "https://example.test/forms/submit", "POST", "name=x", Context{}, cfg, "form")

	tasks, err := db.ListAssessmentTasks(ctx, "assess_obs", "", 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 1 || tasks[0].Kind != "replay" || tasks[0].Target != "https://example.test/api/orders?id=1" {
		t.Fatalf("resource-aware scheduling failed: %#v", tasks)
	}
	nodes, err := e.Graph.Rank(ctx, "request_observation", 20)
	if err != nil || len(nodes) != 3 {
		t.Fatalf("expected provenance for every observation, nodes=%#v err=%v", nodes, err)
	}
	foundFont := false
	for _, node := range nodes {
		if node.Props["resource_class"] == "static" && node.Props["originating_page"] == page.URL && node.Props["evidence_ref"] == "assessment-task://task_browser" {
			foundFont = true
		}
	}
	if !foundFont {
		t.Fatalf("static observation lost provenance: %#v", nodes)
	}
}

type replayRoundTripper func(*http.Request) (*http.Response, error)

func (f replayRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestContextPreservingReplayUsesSessionReferenceWithoutLeakingSecrets(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "replay.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_replay", Target: "https://example.test/"}); err != nil {
		t.Fatal(err)
	}
	sessions, _ := session.NewStore(filepath.Join(dir, "sessions"))
	lab := identity.NewLab(db, sessions)
	id, err := lab.Create(ctx, "user", "alice", true)
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := lab.SessionFor(ctx, id.ID)
	sess.Headers["Authorization"] = "Bearer very-secret-token"
	sess.Cookies["sid"] = "private-cookie"
	if err := sessions.Save(sess); err != nil {
		t.Fatal(err)
	}
	sc := scope.Manifest{Version: 1, AllowedDomains: []string{"example.test"}, AllowedPorts: []int{443}, AllowedPaths: []string{"/*"}, MaxRequestRate: 100, MaxConcurrency: 2}
	pol := policy.Policy{Version: 1, AllowedRisks: []model.Risk{model.RiskSafe}}
	ex := exchange.NewGuarded(db, lab, guard.New(sc, pol, 2))
	ex.HTTP = &http.Client{Transport: replayRoundTripper(func(req *http.Request) (*http.Response, error) {
		if req.Method != "GET" || req.Header.Get("Origin") != "https://example.test" || req.Header.Get("Authorization") != "Bearer very-secret-token" || !strings.Contains(req.Header.Get("Cookie"), "sid=private-cookie") {
			t.Fatalf("replay lost request/session context: method=%s headers=%v", req.Method, req.Header)
		}
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"ok":true}`)), Request: req}, nil
	})}
	g := graph.New(db)
	obs, err := g.UpsertNode(ctx, "request_observation", "obs-1", map[string]string{"source_task": "task_browser"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{Core: &engine.Engine{Scope: sc, Policy: pol}, DB: db, Graph: g, Deps: conductor.Deps{Ex: ex}}
	req := BrowserRequest{URL: "https://example.test/api/me", Method: "GET", Headers: map[string]string{"Origin": "https://example.test"}, ResourceClass: ResourceAPI, Identity: id.ID, AuthContext: sess.ID}
	task := model.AssessmentTask{ID: "task_replay", AssessmentID: "assess_replay", Kind: "replay", Target: req.URL, PayloadJSON: mustJSON(replayTaskPayload{Request: req, ObservationID: obs.ID})}
	result, status, err := e.executeReplay(ctx, task)
	if err != nil || status != "completed" {
		t.Fatalf("replay failed status=%q err=%v result=%#v", status, err, result)
	}
	b, _ := json.Marshal(result)
	if strings.Contains(string(b), "very-secret-token") || strings.Contains(string(b), "private-cookie") {
		t.Fatalf("public replay result leaked session secrets: %s", b)
	}
}

func TestReplayDefersIncompleteOrStateChangingRequests(t *testing.T) {
	for _, req := range []BrowserRequest{
		{URL: "https://example.test/api", Method: "POST", ResourceClass: ResourceAPI, PostData: `{"x":1}`},
		{URL: "https://example.test/api", Method: "GET", ResourceClass: ResourceAPI, ContextGaps: []string{"x-csrf-token"}},
		{URL: "https://example.test/api?token=%5BREDACTED%5D", Method: "GET", ResourceClass: ResourceAPI},
	} {
		if ok, _ := replayAllowed(req); ok {
			t.Fatalf("unsafe/incomplete replay accepted: %#v", req)
		}
	}
	query := BrowserRequest{URL: "https://example.test/graphql", Method: "POST", ResourceClass: ResourceGraphQL, PostData: `{"query":"query Me { me { id } }"}`}
	if ok, reason := replayAllowed(query); !ok {
		t.Fatalf("read-only GraphQL replay rejected: %s", reason)
	}
}

func TestObjectInferenceSelectsUUIDInteractions(t *testing.T) {
	uuid := "11111111-1111-4111-8111-111111111111"
	req := BrowserRequest{
		URL: "https://example.test/api/projects/" + uuid, Method: "GET", ResourceClass: ResourceAPI,
		PostData: `{"variables":{"workspaceId":"22222222-2222-4222-8222-222222222222"}}`,
		Identity: "id_a", OriginatingPage: "https://example.test/dashboard",
	}
	req.Objects = inferObjectReferences(req)
	if len(req.Objects) != 2 || authzSelectionScore(req) < 110 {
		t.Fatalf("object-bearing interaction not selected: refs=%#v score=%d", req.Objects, authzSelectionScore(req))
	}
	seen := map[string]bool{}
	for _, object := range req.Objects {
		seen[object.Type] = true
	}
	if !seen["project"] || !seen["workspace"] {
		t.Fatalf("ownership types not inferred: %#v", req.Objects)
	}
}

func TestCDNUUIDIsWeakEvidenceAndCannotUnlockAuthorization(t *testing.T) {
	req := BrowserRequest{
		URL:    "https://cdn.example.test/assets/550e8400-e29b-41d4-a716-446655440000/bundle.json",
		Method: "GET", ResourceClass: ResourceAPI, Identity: "alice", OriginatingPage: "https://app.example.test/",
	}
	req.Objects = inferObjectReferences(req)
	if len(req.Objects) != 1 || req.Objects[0].Confidence != 18 || !stringSliceContains(req.Objects[0].Evidence, "observed_in_cdn_path") {
		t.Fatalf("CDN UUID did not retain weak provenance: %#v", req.Objects)
	}
	if hasStrongObjectReference(req) {
		t.Fatalf("weak CDN evidence could unlock authorization experiment: %#v", req.Objects)
	}
}

func stringSliceContains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func TestSelectiveAuthzExperimentRequiresIndependentStableReplay(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "authz-diff.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_authz", Target: "https://example.test/"}); err != nil {
		t.Fatal(err)
	}
	sessions, _ := session.NewStore(filepath.Join(dir, "sessions"))
	lab := identity.NewLab(db, sessions)
	a, _ := lab.Bootstrap(ctx, "user", "alice", "session=alice", "")
	b, _ := lab.Bootstrap(ctx, "user", "bob", "session=bob", "")
	sc := scope.Manifest{Version: 1, AllowedDomains: []string{"example.test"}, AllowedPorts: []int{443}, AllowedPaths: []string{"/*"}, MaxRequestRate: 100, MaxConcurrency: 2}
	pol := policy.Policy{Version: 1, AllowedRisks: []model.Risk{model.RiskSafe, model.RiskActive}}
	ex := exchange.NewGuarded(db, lab, guard.New(sc, pol, 2))
	requests := 0
	ex.HTTP = &http.Client{Transport: replayRoundTripper(func(req *http.Request) (*http.Response, error) {
		requests++
		cookie := req.Header.Get("Cookie")
		want := "session=alice"
		forbid := "session=bob"
		if requests%2 == 0 {
			want, forbid = forbid, want
		}
		if !strings.Contains(cookie, want) || strings.Contains(cookie, forbid) {
			t.Fatalf("cross-identity request mixed sessions request=%d cookie=%q", requests, cookie)
		}
		body := `{"project_id":"11111111-1111-4111-8111-111111111111","owner_id":"alice","secret":"launch-code"}`
		return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
	})}
	g := graph.New(db)
	obs, _ := g.UpsertNode(ctx, "request_observation", "authz-obs", map[string]string{"identity": a.Identity.ID}, 1)
	e := &Engine{Core: &engine.Engine{Scope: sc, Policy: pol}, DB: db, Graph: g, Deps: conductor.Deps{Ex: ex, Lab: lab, DB: db}}
	request := BrowserRequest{
		URL: "https://example.test/api/projects/11111111-1111-4111-8111-111111111111", Method: "GET",
		ResourceClass: ResourceAPI, Identity: a.Identity.ID, AuthContext: a.Session.ID,
	}
	if err := db.AddRequestObservation(ctx, model.RequestObservation{
		ID: "obs_authz", AssessmentID: "assess_authz", SourceTask: "task_browser", Kind: "fetch_observation",
		Method: request.Method, URL: request.URL, IdentityID: a.Identity.ID, AuthContext: a.Session.ID,
		ResourceClass: string(ResourceAPI), RequestJSON: mustJSON(request), ObjectsJSON: mustJSON(inferObjectReferences(request)), EvidenceJSON: "[]",
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.AddExperiment(ctx, model.Experiment{
		ID: "exp_authz", AssessmentID: "assess_authz", HypothesisID: "hyp_authz", ObservationID: "obs_authz",
		Kind: "cross_identity_authorization", Objective: "test isolated identities", PreconditionsJSON: "{}",
		IndependentVariableJSON: `{"identity":["alice","bob"]}`, ControlsJSON: `{"repetitions":2}`,
		ExpectedObservationJSON: `{"secure":"denied"}`, Status: "planned",
	}); err != nil {
		t.Fatal(err)
	}
	payload := authzExperimentPayload{Request: request, ObservationID: "obs_authz", ObservationNodeID: obs.ID, HypothesisID: "hyp_authz", ExperimentID: "exp_authz", IdentityA: a.Identity.ID, IdentityB: b.Identity.ID, Objects: inferObjectReferences(request)}
	task := model.AssessmentTask{ID: "task_authz", AssessmentID: "assess_authz", Kind: "authz_diff", Target: request.URL, PayloadJSON: mustJSON(payload)}
	result, status, err := e.executeAuthzExperiment(ctx, task, DefaultConfig())
	if err != nil || status != "completed" || requests != 4 {
		t.Fatalf("independent experiment failed status=%q requests=%d err=%v result=%#v", status, requests, err, result)
	}
	findings, err := db.ListAssessmentFindings(ctx, "assess_authz")
	if err != nil || len(findings) != 1 {
		t.Fatalf("stable BOLA was not linked: findings=%#v err=%v", findings, err)
	}
	if !containsString(findings[0].Tags, "proof:proven") || !containsString(findings[0].Tags, "independent_replay") {
		t.Fatalf("finding lacks independent proof tags: %#v", findings[0].Tags)
	}
	counts, err := db.ScientificCounts(ctx, "assess_authz")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"observations": 1, "experiments": 1, "runs": 4, "claims": 1, "proofs": 0, "edges": 10}
	for kind, n := range want {
		if counts[kind] != n {
			t.Fatalf("scientific %s=%d want=%d; all=%#v", kind, counts[kind], n, counts)
		}
	}
}

func containsString(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
