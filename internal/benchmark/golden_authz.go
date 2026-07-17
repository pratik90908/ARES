package benchmark

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/pratik90908/ARES/adapters/crawl"
	"github.com/pratik90908/ARES/adapters/jsanalyze"
	"github.com/pratik90908/ARES/adapters/tech"
	"github.com/pratik90908/ARES/internal/artifact"
	"github.com/pratik90908/ARES/internal/assessment"
	"github.com/pratik90908/ARES/internal/authzlab"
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

// RunGoldenAuthorization launches the loopback authorization lab and runs the
// real persistent-CDP assessment against it. It is self-contained: no operator
// engagement config or external target is consulted.
func RunGoldenAuthorization(ctx context.Context) (Report, error) {
	if assessment.DetectBrowserExecutable() == "" {
		return Report{}, fmt.Errorf("golden authorization benchmark requires Chrome, Brave, Edge, or Chromium")
	}
	labServer, err := authzlab.Start()
	if err != nil {
		return Report{}, err
	}
	defer labServer.Close()
	dir := os.Getenv("ARES_GOLDEN_STATE_DIR")
	cleanup := false
	if dir == "" {
		dir, err = os.MkdirTemp("", "ares-authz-golden-")
		cleanup = true
	} else if err = os.MkdirAll(dir, 0o700); err != nil {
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
	parsed, _ := url.Parse(labServer.URL)
	port, _ := strconv.Atoi(parsed.Port())
	sc := scope.Manifest{
		Version: 1, Name: "ARES golden authorization lab", AllowedIPs: []string{"127.0.0.1"},
		AllowedPorts: []int{port}, AllowedPaths: []string{"/*"}, MaxRequestRate: 100, MaxConcurrency: 4,
	}
	pol := policy.Policy{
		Version: 1, Name: "golden authorization active",
		AllowedOperations: []string{"technology.identify", "web.crawl", "js.analyze", "http.request"},
		AllowedTools:      []string{"tech", "crawl", "jsanalyze", "httpreq"},
		// The lab is loopback-only and deliberately vulnerable. Final finding
		// validation is tagged intrusive even though the golden path only replays
		// observed read interactions, so the benchmark must explicitly authorize
		// that proof phase.
		AllowedRisks: []model.Risk{model.RiskPassive, model.RiskSafe, model.RiskActive, model.RiskIntrusive},
	}
	registry := tool.NewRegistry(tech.Adapter{}, crawl.Adapter{MaxPages: 12, RatePerSecond: 100}, jsanalyze.Adapter{MaxScripts: 8})
	core := &engine.Engine{Scope: sc, Policy: pol, Registry: registry, Runner: local.Runner{BaseDir: dir}, Artifacts: artifacts, DB: db, AutoCandidates: true}
	identityLab := identity.NewLab(db, sessions)
	alice, err := identityLab.Bootstrap(ctx, "user", "alice", labServer.Cookie(labServer.Alice), "")
	if err != nil {
		return Report{}, err
	}
	bob, err := identityLab.Bootstrap(ctx, "user", "bob", labServer.Cookie(labServer.Bob), "")
	if err != nil {
		return Report{}, err
	}
	g := graph.New(db)
	ex := exchange.NewGuarded(db, identityLab, guard.New(sc, pol, 4))
	h := hunt.New(db, g)
	h.Mem = memory.New(dir)
	deps := conductor.Deps{Hunt: h, Ex: ex, Lab: identityLab, DB: db, Mem: h.Mem}
	ae := &assessment.Engine{Core: core, DB: db, Graph: g, Deps: deps}
	fallback := assessment.HTTPBrowser{Exchange: ex}
	browser := assessment.NewSmartBrowser(identityLab, fallback, dir, func(target string) bool { return sc.Check(target).Allowed })
	defer browser.Close()
	ae.Browser = browser
	rate.SetGlobal(100, 4)
	cfg := assessment.DefaultConfig()
	cfg.Workers = 3
	cfg.MaxTasks = 140
	cfg.MaxDuration = 45 * time.Second
	cfg.DiscoveryTimeout = 3 * time.Second
	cfg.NavigationFrontier = 8
	cfg.PackPayloadBudget = 2
	manifest := Manifest{Version: 1, Cases: []Case{{
		ID: "golden-chained-authorization", Target: labServer.URL + "/", Expected: "BOLA",
		Notes:     "discover ownership-bearing interactions and selectively prove cross-identity impact",
		IdentityA: alice.Identity.ID, IdentityB: bob.Identity.ID,
		PlantedFlaws: 3, MinCoverage: 4, MaxFalsePositives: 1, MaxCrossIdentityExperiments: 6,
		RequireScientificProvenance: true, RequireCausalActions: true, MaxTasks: cfg.MaxTasks,
	}}}
	return Run(ctx, ae, manifest, cfg)
}
