package assessment

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pratik90908/ARES/adapters/crawl"
	"github.com/pratik90908/ARES/adapters/jsanalyze"
	"github.com/pratik90908/ARES/adapters/tech"
	"github.com/pratik90908/ARES/internal/artifact"
	"github.com/pratik90908/ARES/internal/conductor"
	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/engine"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/graph"
	"github.com/pratik90908/ARES/internal/guard"
	"github.com/pratik90908/ARES/internal/hunt"
	"github.com/pratik90908/ARES/internal/identity"
	"github.com/pratik90908/ARES/internal/memory"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/policy"
	"github.com/pratik90908/ARES/internal/runner/local"
	"github.com/pratik90908/ARES/internal/scope"
	"github.com/pratik90908/ARES/internal/session"
	"github.com/pratik90908/ARES/internal/tool"
)

func TestAutonomousAssessmentClosesDynamicQueue(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		q := r.URL.Query().Get("q")
		fmt.Fprintf(w, `<html><body><a href="/item?id=1">item</a><a href="/docs/internal/email">Email internals</a><a href="https://github.com/example/service">Source code</a><p>Amazon SES invokes a Lambda and checks the From address against a submitter group.</p><form action="/search" method="GET"><input name="q"></form><div>%s</div><script>fetch('/api/v1/users?id=1')</script></body></html>`, q)
	}))
	defer server.Close()
	u, _ := url.Parse(server.URL)
	port := u.Port()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "incoming.ts"), []byte(`export async function incoming(message) {
  if (message.receipt.spamVerdict.status !== 'PASS') throw Error('spam')
  const sender = parse(message.content).from
  const user = await listUsersInGroup('submitter')
  return publish('/api/v1/users', {sender, user})
}`), 0600); err != nil {
		t.Fatal(err)
	}
	db, err := database.Open(filepath.Join(dir, "ares.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	art, _ := artifact.New(filepath.Join(dir, "artifacts"), 10<<20)
	sessions, _ := session.NewStore(filepath.Join(dir, "sessions"))
	sc := scope.Manifest{Version: 1, AllowedIPs: []string{"127.0.0.1"}, AllowedPorts: []int{mustPort(port)}, AllowedPaths: []string{"/*"}, MaxRequestRate: 100, MaxConcurrency: 4}
	pol := policy.Policy{Version: 1, AllowedOperations: []string{"technology.identify", "web.crawl", "js.analyze", "http.request"}, AllowedTools: []string{"tech", "crawl", "jsanalyze", "httpreq"}, AllowedRisks: []model.Risk{model.RiskSafe, model.RiskIntrusive}}
	reg := tool.NewRegistry(tech.Adapter{}, crawl.Adapter{MaxPages: 10, RatePerSecond: 100}, jsanalyze.Adapter{MaxScripts: 5})
	core := &engine.Engine{Scope: sc, Policy: pol, Registry: reg, Runner: local.Runner{BaseDir: dir}, Artifacts: art, DB: db, AutoCandidates: true}
	lab := identity.NewLab(db, sessions)
	g := graph.New(db)
	ex := exchange.NewGuarded(db, lab, guard.New(sc, pol, 4))
	h := hunt.New(db, g)
	h.Mem = memory.New(dir)
	ae := &Engine{Core: core, DB: db, Graph: g, Deps: conductor.Deps{Hunt: h, Ex: ex, Lab: lab, DB: db, Mem: h.Mem}, Browser: HTTPBrowser{Exchange: ex}}
	cfg := DefaultConfig()
	cfg.Workers = 4
	cfg.MaxTasks = 180
	cfg.MaxDuration = 20 * time.Second
	cfg.Lease = time.Second
	a, err := ae.Start(context.Background(), server.URL+"/?q=hello", Context{SourcePath: dir}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	st, err := ae.Run(context.Background(), a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != "completed" || st.Tasks["queued"] != 0 || st.Tasks["running"] != 0 {
		t.Fatalf("assessment did not close: %#v", st)
	}
	if st.Tasks["completed"] < 5 {
		t.Fatalf("expected mapped missions, got %#v", st.Tasks)
	}
	tasks, err := db.ListAssessmentTasks(context.Background(), a.ID, "", 200)
	if err != nil {
		t.Fatal(err)
	}
	seenAttack := false
	seenBrowser := false
	for _, task := range tasks {
		seenAttack = seenAttack || task.Kind == "attack"
		seenBrowser = seenBrowser || task.Kind == "browser"
	}
	if !seenAttack || !seenBrowser {
		t.Fatalf("missing autonomous stages attack=%v browser=%v", seenAttack, seenBrowser)
	}
	if st.HypothesisCounts["supported"] == 0 || st.Coverage == 0 {
		t.Fatalf("research controller did not correlate source and deployment: %#v", st)
	}
	report, err := ae.MarkdownReport(context.Background(), a.ID)
	if err != nil || !strings.Contains(report, "Execution coverage") || !strings.Contains(report, "Research hypotheses") || !strings.Contains(report, a.ID) {
		t.Fatalf("invalid report err=%v report=%q", err, report)
	}
	steered, err := ae.Steer(context.Background(), a.ID, server.URL+"/new?url=http://127.0.0.1", "prioritize server-side fetch paths")
	if err != nil || steered.State != "paused" {
		t.Fatalf("steer did not reopen assessment: %#v err=%v", steered, err)
	}
	resumed, err := ae.Run(context.Background(), a.ID)
	if err != nil || resumed.State != "completed" || resumed.Tasks["queued"] != 0 {
		t.Fatalf("resume did not close steered work: %#v err=%v", resumed, err)
	}
}

func TestAssessmentRejectsForeignIdentityBeforeCreation(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "identity-boundary.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	sc := scope.Manifest{Version: 1, AllowedDomains: []string{"example.test"}, AllowedPorts: []int{443}, AllowedPaths: []string{"/*"}}
	lab := identity.NewLab(db, nil)
	ae := &Engine{
		Core:    &engine.Engine{Scope: sc},
		DB:      db,
		Graph:   graph.New(db),
		Deps:    conductor.Deps{Lab: lab, DB: db},
		Browser: HTTPBrowser{},
	}
	_, err = ae.Start(ctx, "https://example.test/", Context{IdentityA: "id_from_another_state"}, DefaultConfig())
	if err == nil || !strings.Contains(err.Error(), "not present in the selected assessment state") {
		t.Fatalf("expected precise foreign identity rejection, got %v", err)
	}
	if strings.Contains(err.Error(), "sql: no rows") {
		t.Fatalf("database implementation leaked through identity boundary: %v", err)
	}
	assessments, listErr := db.ListAssessments(ctx, "", 10)
	if listErr != nil {
		t.Fatal(listErr)
	}
	if len(assessments) != 0 {
		t.Fatalf("identity preflight created assessment state: %#v", assessments)
	}
}

func TestHTTPBrowserFollowsRedirectAndParsesLateForms(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		fmt.Fprintf(w, `<html><body>%s<a href="/search?a=1&amp;b=2">search</a><form action="/submit" method="POST"><input name="command"></form></body></html>`, strings.Repeat("x", 3000))
	}))
	defer server.Close()
	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "browser.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	u, _ := url.Parse(server.URL)
	port := mustPort(u.Port())
	sc := scope.Manifest{Version: 1, AllowedIPs: []string{"127.0.0.1"}, AllowedPorts: []int{port}, AllowedPaths: []string{"/*"}, MaxConcurrency: 2}
	pol := policy.Policy{Version: 1, AllowedOperations: []string{"http.request"}, AllowedTools: []string{"httpreq"}, AllowedRisks: []model.Risk{model.RiskSafe}}
	ex := exchange.NewGuarded(db, nil, guard.New(sc, pol, 2))
	r, err := (HTTPBrowser{Exchange: ex}).Explore(context.Background(), server.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	hasCommand := false
	if len(r.Forms) == 1 {
		_, hasCommand = r.Forms[0].Fields["command"]
	}
	if len(r.Redirects) != 1 || len(r.Forms) != 1 || !hasCommand {
		t.Fatalf("browser missed redirect or late form: %#v", r)
	}
	decodedLink := false
	for _, link := range r.Links {
		decodedLink = decodedLink || strings.Contains(link, "a=1&b=2")
	}
	if !decodedLink {
		t.Fatalf("browser did not decode HTML URL entities: %#v", r.Links)
	}
}

func TestHTTPBrowserDoesNotFollowCrossHostRedirect(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://example.com/production", http.StatusFound)
	}))
	defer server.Close()
	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "browser-boundary.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	u, _ := url.Parse(server.URL)
	sc := scope.Manifest{Version: 1, AllowedIPs: []string{"127.0.0.1"}, AllowedDomains: []string{"example.com"}, AllowedPorts: []int{mustPort(u.Port()), 443}, AllowedPaths: []string{"/*"}, MaxConcurrency: 2}
	pol := policy.Policy{Version: 1, AllowedOperations: []string{"http.request"}, AllowedTools: []string{"httpreq"}, AllowedRisks: []model.Risk{model.RiskSafe}}
	ex := exchange.NewGuarded(db, nil, guard.New(sc, pol, 2))
	r, err := (HTTPBrowser{Exchange: ex}).Explore(context.Background(), server.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Redirects) != 1 || r.URL != server.URL || r.Status != http.StatusFound {
		t.Fatalf("cross-host redirect was followed: %#v", r)
	}
}

func TestBrowserResearchHintsAndSourceCorrelation(t *testing.T) {
	hints := extractResearchHints(`<a href="https://github.com/example/service">Source code</a><p>Amazon SES invokes a Lambda which checks the submitter group.</p>`)
	joined := strings.Join(hints, " ")
	for _, want := range []string{"github.com", "source code", "amazon ses", "lambda", "submitter"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("missing research hint %q in %#v", want, hints)
		}
	}
	dir := t.TempDir()
	source := `export async function handler(message) {
  if (message.receipt.spamVerdict.status !== 'PASS') throw Error('spam')
  const sender = parse(message.content).from
  const user = await listUsersInGroup('submitter')
  return publish({ sender, user })
}`
	if err := os.WriteFile(filepath.Join(dir, "incoming.ts"), []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := correlateSource(context.Background(), dir, "https://test.example.gov/docs/internal/email", "async_ingress")
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Matches) == 0 || result.FilesRead != 1 {
		t.Fatalf("source correlation missed trust path: %#v", result)
	}
}

func TestAssessmentRootBoundaryAndStaticFilter(t *testing.T) {
	db, err := database.Open(filepath.Join(t.TempDir(), "root-boundary.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.CreateAssessment(ctx, model.Assessment{ID: "assess_boundary", Target: "https://research.example.test"}); err != nil {
		t.Fatal(err)
	}
	e := Engine{DB: db}
	if !e.withinAssessmentRoot(ctx, "assess_boundary", "https://research.example.test/api", false) {
		t.Fatal("same host rejected")
	}
	if e.withinAssessmentRoot(ctx, "assess_boundary", "https://example.test/", false) {
		t.Fatal("cross-host navigation accepted without steering")
	}
	if !e.withinAssessmentRoot(ctx, "assess_boundary", "https://example.test/", true) {
		t.Fatal("explicit steering should allow an in-scope host")
	}
	if !isStaticTarget("https://research.example.test/assets/icon.png?v=1") || isStaticTarget("https://research.example.test/api/items") {
		t.Fatal("static target classification failed")
	}
}

func mustPort(v string) int { var n int; fmt.Sscanf(v, "%d", &n); return n }
