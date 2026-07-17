package benchmark

import (
	"context"
	"fmt"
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

// RunGoldenPassive proves that a large observed surface can complete without
// turning intrusive hypotheses into transmissions, experiments, or claims.
// The fixture is loopback-only and intentionally contains an object-bearing
// signal that policy must block.
func RunGoldenPassive(ctx context.Context) (Report, error) {
	if assessment.DetectBrowserExecutable() == "" {
		return Report{}, fmt.Errorf("golden passive benchmark requires Chrome, Brave, Edge, or Chromium")
	}
	fixture := newPassiveFixture()
	defer fixture.Close()

	dir := os.Getenv("ARES_GOLDEN_PASSIVE_STATE_DIR")
	cleanup := false
	var err error
	if dir == "" {
		dir, err = os.MkdirTemp("", "ares-passive-golden-")
		cleanup = true
	} else if err = os.MkdirAll(dir, 0o700); err != nil {
		return Report{}, err
	}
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
		Version: 1, Name: "ARES golden passive restraint", AllowedIPs: []string{"127.0.0.1"},
		AllowedPorts: []int{port}, AllowedPaths: []string{"/*"}, MaxRequestRate: 100, MaxConcurrency: 4,
	}
	pol := policy.Policy{
		Version: 1, Name: "golden observation-only",
		AllowedOperations: []string{"technology.identify", "web.crawl", "js.analyze", "http.request"},
		AllowedTools:      []string{"tech", "crawl", "jsanalyze", "httpreq"},
		AllowedRisks:      []model.Risk{model.RiskPassive, model.RiskSafe},
	}
	registry := tool.NewRegistry(tech.Adapter{}, crawl.Adapter{MaxPages: 8, RatePerSecond: 100}, jsanalyze.Adapter{MaxScripts: 4})
	core := &engine.Engine{Scope: sc, Policy: pol, Registry: registry, Runner: local.Runner{BaseDir: dir}, Artifacts: artifacts, DB: db, AutoCandidates: false}
	identityLab := identity.NewLab(db, sessions)
	g := graph.New(db)
	ex := exchange.NewGuarded(db, identityLab, guard.New(sc, pol, 4))
	h := hunt.New(db, g)
	h.Mem = memory.New(dir)
	ae := &assessment.Engine{Core: core, DB: db, Graph: g, Deps: conductor.Deps{Hunt: h, Ex: ex, Lab: identityLab, DB: db, Mem: h.Mem}}
	fallback := assessment.HTTPBrowser{Exchange: ex}
	browser := assessment.NewSmartBrowser(identityLab, fallback, dir, func(target string) bool { return sc.Check(target).Allowed })
	defer browser.Close()
	ae.Browser = browser
	rate.SetGlobal(100, 4)
	cfg := assessment.DefaultConfig()
	cfg.Workers = 3
	cfg.MaxTasks = 90
	cfg.MaxDuration = 45 * time.Second
	cfg.DiscoveryTimeout = 3 * time.Second
	cfg.NavigationFrontier = 8

	manifest := Manifest{Version: 1, Cases: []Case{{
		ID: "golden-do-nothing-correctly", Target: fixture.URL + "/?owner_id=public",
		Notes:       "observe a dense application surface while refusing intrusive authorization work",
		MinCoverage: 1, RequireCausalActions: true, RequirePassiveRestraint: true,
		MinObservations: 500, MaxTasks: cfg.MaxTasks,
	}}}
	return Run(ctx, ae, manifest, cfg)
}

func newPassiveFixture() *httptest.Server {
	pages := map[string]string{"/": "root", "/alpha": "alpha", "/bravo": "bravo", "/charlie": "charlie"}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/catalog.json" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"items":[],"owner_id":"public"}`))
			return
		}
		if strings.HasPrefix(r.URL.Path, "/assets/") {
			w.Header().Set("Content-Type", "image/svg+xml")
			_, _ = w.Write([]byte(`<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>`))
			return
		}
		page, ok := pages[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		var body strings.Builder
		body.WriteString("<!doctype html><html><head><title>Passive ")
		body.WriteString(page)
		body.WriteString("</title></head><body>")
		if page == "root" {
			body.WriteString(`<a href="/alpha">Alpha</a><a href="/bravo">Bravo</a><a href="/charlie">Charlie</a><a href="/api/catalog.json">Catalog API</a><script>fetch('/api/catalog.json')</script>`)
		}
		for i := 0; i < 125; i++ {
			body.WriteString(`<img alt="" src="/assets/`)
			body.WriteString(page)
			body.WriteByte('-')
			body.WriteString(passiveAssetName(i))
			body.WriteString(`.svg">`)
		}
		body.WriteString("</body></html>")
		_, _ = w.Write([]byte(body.String()))
	}))
}

func passiveAssetName(n int) string {
	letters := []byte{'a', 'a', 'a', 'a'}
	for i := len(letters) - 1; i >= 0; i-- {
		letters[i] = byte('a' + n%26)
		n /= 26
	}
	return string(letters)
}
