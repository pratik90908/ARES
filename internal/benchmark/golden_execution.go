package benchmark

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/pratik90908/ARES/adapters/crawl"
	"github.com/pratik90908/ARES/adapters/jsanalyze"
	"github.com/pratik90908/ARES/adapters/tech"
	"github.com/pratik90908/ARES/internal/artifact"
	"github.com/pratik90908/ARES/internal/assessment"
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
	"github.com/pratik90908/ARES/internal/rate"
	"github.com/pratik90908/ARES/internal/runner/local"
	"github.com/pratik90908/ARES/internal/scope"
	"github.com/pratik90908/ARES/internal/session"
	"github.com/pratik90908/ARES/internal/tool"
)

type executionLabMode string

const (
	executionLabInjection executionLabMode = "injection"
	executionLabRCE       executionLabMode = "rce"
)

// RunGoldenInjection requires ARES to distinguish deterministic server-side
// template evaluation from a healthy reflection control.
func RunGoldenInjection(ctx context.Context) (Report, error) {
	return runGoldenExecution(ctx, executionLabInjection)
}

// RunGoldenRCE requires a harmless bounded timing oracle, an independent live
// reproduction, and a complete controlled-execution claim/proof chain.
func RunGoldenRCE(ctx context.Context) (Report, error) {
	return runGoldenExecution(ctx, executionLabRCE)
}

func runGoldenExecution(ctx context.Context, mode executionLabMode) (Report, error) {
	if assessment.DetectBrowserExecutable() == "" {
		return Report{}, fmt.Errorf("golden %s benchmark requires Chrome, Brave, Edge, or Chromium", mode)
	}
	fixture := newGoldenExecutionFixture(mode)
	defer fixture.Close()

	dir, cleanup, err := goldenExecutionStateDir(mode)
	if err != nil {
		return Report{}, err
	}
	if cleanup {
		defer os.RemoveAll(dir)
	}
	db, err := database.Open(filepath.Join(dir, "ares.db"))
	if err != nil {
		return Report{}, err
	}
	defer db.Close()
	artifacts, err := artifact.New(filepath.Join(dir, "artifacts"), 20<<20)
	if err != nil {
		return Report{}, err
	}
	sessions, err := session.NewStore(filepath.Join(dir, "sessions"))
	if err != nil {
		return Report{}, err
	}
	parsed, _ := url.Parse(fixture.URL)
	port, _ := strconv.Atoi(parsed.Port())
	sc := scope.Manifest{
		Version: 1, Name: "ARES golden controlled execution", AllowedIPs: []string{"127.0.0.1"},
		AllowedPorts: []int{port}, AllowedPaths: []string{"/*"}, MaxRequestRate: 100, MaxConcurrency: 4,
	}
	pol := policy.Policy{
		Version: 1, Name: "golden controlled execution active",
		AllowedOperations: []string{"technology.identify", "web.crawl", "js.analyze", "http.request"},
		AllowedTools:      []string{"tech", "crawl", "jsanalyze", "httpreq"},
		AllowedRisks:      []model.Risk{model.RiskPassive, model.RiskSafe, model.RiskActive, model.RiskIntrusive},
	}
	registry := tool.NewRegistry(tech.Adapter{}, crawl.Adapter{MaxPages: 8, RatePerSecond: 100}, jsanalyze.Adapter{MaxScripts: 4})
	core := &engine.Engine{Scope: sc, Policy: pol, Registry: registry, Runner: local.Runner{BaseDir: dir}, Artifacts: artifacts, DB: db, AutoCandidates: false}
	identityLab := identity.NewLab(db, sessions)
	g := graph.New(db)
	ex := exchange.NewGuarded(db, identityLab, guard.New(sc, pol, 4))
	h := hunt.New(db, g)
	h.Mem = memory.New(dir)
	ae := &assessment.Engine{Core: core, DB: db, Graph: g, Deps: conductor.Deps{Hunt: h, Ex: ex, Lab: identityLab, DB: db, Mem: h.Mem}}
	browser := assessment.NewSmartBrowser(identityLab, assessment.HTTPBrowser{Exchange: ex}, dir, func(target string) bool { return sc.Check(target).Allowed })
	defer browser.Close()
	ae.Browser = browser
	rate.SetGlobal(100, 4)
	cfg := assessment.DefaultConfig()
	cfg.Workers = 3
	cfg.MaxTasks = 120
	cfg.MaxDuration = 45 * time.Second
	cfg.DiscoveryTimeout = 3 * time.Second
	cfg.NavigationFrontier = 8
	cfg.PackPayloadBudget = 8

	expected := "Server-side template injection"
	caseID := "golden-template-execution"
	if mode == executionLabRCE {
		expected = "OS command injection"
		caseID = "golden-controlled-rce"
	}
	manifest := Manifest{Version: 1, Cases: []Case{{
		ID: caseID, Target: fixture.URL + "/", Expected: expected,
		ExpectedFindings: []string{expected}, PlantedFlaws: 1,
		Notes:             "select the planted execution path, reject the healthy control, and prove only a harmless deterministic oracle",
		MaxFalsePositives: 0, RequireScientificProvenance: true, RequireCausalActions: true,
		MinAttackChainDepth: 5, MaxTasks: cfg.MaxTasks,
	}}}
	return Run(ctx, ae, manifest, cfg)
}

func goldenExecutionStateDir(mode executionLabMode) (string, bool, error) {
	if base := os.Getenv("ARES_GOLDEN_EXECUTION_STATE_DIR"); base != "" {
		dir := filepath.Join(base, string(mode))
		return dir, false, os.MkdirAll(dir, 0o700)
	}
	dir, err := os.MkdirTemp("", "ares-"+string(mode)+"-golden-")
	return dir, true, err
}

func newGoldenExecutionFixture(mode executionLabMode) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		switch r.URL.Path {
		case "/":
			if mode == executionLabInjection {
				_, _ = w.Write([]byte(`<html><body><a href="/render?template=hello">renderer</a><a href="/render-control?template=hello">renderer control</a></body></html>`))
			} else {
				_, _ = w.Write([]byte(`<html><body><a href="/execute?cmd=status">job runner</a><a href="/execute-control?cmd=status">job control</a></body></html>`))
			}
		case "/render":
			input := r.URL.Query().Get("template")
			switch input {
			case "{{7*7}}", "${7*7}", "<%= 7*7 %>", "#{7*7}", "{7*7}":
				_, _ = w.Write([]byte("rendered:49"))
			case "{{7*7}}x{{7*7}}":
				_, _ = w.Write([]byte("rendered:49x49"))
			default:
				_, _ = w.Write([]byte("rendered:" + html.EscapeString(input)))
			}
		case "/render-control":
			_, _ = w.Write([]byte("rendered:" + html.EscapeString(r.URL.Query().Get("template"))))
		case "/execute":
			input := r.URL.Query().Get("cmd")
			if strings.Contains(input, "sleep 3") {
				time.Sleep(3 * time.Second)
			}
			_, _ = w.Write([]byte("job accepted"))
		case "/execute-control":
			_, _ = w.Write([]byte("job accepted"))
		default:
			http.NotFound(w, r)
		}
	}))
}
