// Package assessment coordinates ARES as a durable autonomous pentesting
// system: learn -> map -> coordinate -> attack -> independently prove.
package assessment

import (
	"context"
	"crypto/rand"
	stdsql "database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/pratik90908/ARES/internal/conductor"
	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/engine"
	"github.com/pratik90908/ARES/internal/graph"
	"github.com/pratik90908/ARES/internal/guard"
	"github.com/pratik90908/ARES/internal/har"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/operation"
	"github.com/pratik90908/ARES/internal/validate"
	"gopkg.in/yaml.v3"
)

type Context struct {
	Notes      string `json:"notes,omitempty"`
	APIPath    string `json:"api_path,omitempty"`
	HARPath    string `json:"har_path,omitempty"`
	SourcePath string `json:"source_path,omitempty"`
	IdentityA  string `json:"identity_a,omitempty"`
	IdentityB  string `json:"identity_b,omitempty"`
}

type Config struct {
	Workers            int           `json:"workers"`
	MaxTasks           int           `json:"max_tasks"`
	DiscoveryFrontier  int           `json:"discovery_frontier"`
	NavigationFrontier int           `json:"navigation_frontier"`
	PackPayloadBudget  int           `json:"pack_payload_budget"`
	MaxHypotheses      int           `json:"max_hypotheses"`
	MaxPivotsPerHyp    int           `json:"max_pivots_per_hypothesis"`
	StagnationWindow   int           `json:"stagnation_window"`
	DiscoveryTimeout   time.Duration `json:"discovery_timeout"`
	MaxDuration        time.Duration `json:"max_duration"`
	Lease              time.Duration `json:"lease"`
}

func DefaultConfig() Config {
	return Config{Workers: 4, MaxTasks: 300, DiscoveryFrontier: 24, NavigationFrontier: 12, PackPayloadBudget: 8, MaxHypotheses: 100, MaxPivotsPerHyp: 3, StagnationWindow: 3, DiscoveryTimeout: 75 * time.Second, MaxDuration: 45 * time.Minute, Lease: 2 * time.Minute}
}

type Engine struct {
	Core    *engine.Engine
	DB      *database.DB
	Graph   *graph.Store
	Deps    conductor.Deps
	Browser Browser
}

type Status struct {
	ID               string           `json:"id"`
	Target           string           `json:"target"`
	State            string           `json:"state"`
	Phase            string           `json:"phase"`
	Tasks            map[string]int   `json:"tasks"`
	Findings         []map[string]any `json:"findings,omitempty"`
	Events           []map[string]any `json:"events,omitempty"`
	HypothesisCounts map[string]int   `json:"hypothesis_counts,omitempty"`
	Hypotheses       []map[string]any `json:"hypotheses,omitempty"`
	Coverage         int              `json:"coverage_items,omitempty"`
	EventCounts      map[string]int   `json:"event_counts,omitempty"`
	LastEventSeq     int64            `json:"last_event_seq,omitempty"`
	Summary          string           `json:"summary"`
}

func (e *Engine) Start(ctx context.Context, target string, in Context, cfg Config) (model.Assessment, error) {
	if e.Core == nil || e.DB == nil || e.Graph == nil || e.Browser == nil {
		return model.Assessment{}, fmt.Errorf("assessment engine missing core dependencies")
	}
	sd := e.Core.Scope.Check(target)
	if !sd.Allowed {
		return model.Assessment{}, fmt.Errorf("assessment target rejected: %s", sd.Reason)
	}
	if err := e.validateAssessmentIdentities(ctx, in); err != nil {
		return model.Assessment{}, err
	}
	if cfg.Workers < 1 {
		cfg = DefaultConfig()
	}
	if cfg.Workers > 32 {
		cfg.Workers = 32
	}
	if cfg.MaxTasks < 1 {
		cfg.MaxTasks = 300
	}
	if cfg.DiscoveryFrontier < 1 {
		cfg.DiscoveryFrontier = 24
	}
	if cfg.NavigationFrontier < 1 {
		cfg.NavigationFrontier = 12
	}
	if cfg.PackPayloadBudget < 1 {
		cfg.PackPayloadBudget = 8
	}
	if cfg.MaxHypotheses < 1 {
		cfg.MaxHypotheses = 100
	}
	if cfg.MaxPivotsPerHyp < 1 {
		cfg.MaxPivotsPerHyp = 3
	}
	if cfg.StagnationWindow < 2 {
		cfg.StagnationWindow = 3
	}
	if cfg.DiscoveryTimeout <= 0 {
		cfg.DiscoveryTimeout = 75 * time.Second
	}
	if cfg.Lease <= 0 {
		cfg.Lease = 2 * time.Minute
	}
	if cfg.MaxDuration <= 0 {
		cfg.MaxDuration = 45 * time.Minute
	}
	cb, _ := json.Marshal(in)
	fb, _ := json.Marshal(cfg)
	a := model.Assessment{ID: newID("assess"), Target: sd.Canonical, Status: "created", Phase: "learn", ContextJSON: string(cb), ConfigJSON: string(fb), SummaryJSON: "{}"}
	if err := e.DB.CreateAssessment(ctx, a); err != nil {
		return a, err
	}
	e.event(ctx, a.ID, "", "assessment.created", "autonomous assessment created", map[string]any{"target": a.Target, "workers": cfg.Workers})
	if err := e.seed(ctx, a, in, cfg); err != nil {
		_ = e.DB.SetAssessmentState(ctx, a.ID, "failed", "learn", mustJSON(map[string]any{"error": err.Error()}))
		return a, err
	}
	return e.DB.GetAssessment(ctx, a.ID)
}

// validateAssessmentIdentities keeps identity references inside the state store
// selected for this assessment. In particular, --fresh and --state-dir create
// isolated stores, so an ID copied from another run must fail before any
// assessment row or task is created.
func (e *Engine) validateAssessmentIdentities(ctx context.Context, in Context) error {
	if in.IdentityA != "" && in.IdentityA == in.IdentityB {
		return fmt.Errorf("assessment identities must be distinct: identity_a and identity_b both reference %q", in.IdentityA)
	}
	for _, candidate := range []struct {
		field string
		id    string
	}{{"identity_a", in.IdentityA}, {"identity_b", in.IdentityB}} {
		if candidate.id == "" {
			continue
		}
		if e.Deps.Lab == nil {
			return fmt.Errorf("assessment %s %q cannot be validated: identity lab is unavailable", candidate.field, candidate.id)
		}
		if _, err := e.Deps.Lab.Get(ctx, candidate.id); err != nil {
			if errors.Is(err, stdsql.ErrNoRows) {
				return fmt.Errorf("assessment %s %q is not present in the selected assessment state; bootstrap the identity in this state or omit it", candidate.field, candidate.id)
			}
			return fmt.Errorf("validate assessment %s %q: %w", candidate.field, candidate.id, err)
		}
	}
	return nil
}

func (e *Engine) seed(ctx context.Context, a model.Assessment, in Context, cfg Config) error {
	host, base := targetForms(a.Target)
	if host != "" && !strings.Contains(a.Target, "://") {
		e.enqueueOperation(ctx, a.ID, "surface.discover", host, "passive", 90, "", nil, cfg)
		e.enqueueOperation(ctx, a.ID, "dns.resolve", host, "passive", 88, "", nil, cfg)
		e.enqueueOperation(ctx, a.ID, "host.probe", host, "safe", 86, "", nil, cfg)
	}
	for _, op := range []string{"technology.identify", "web.crawl", "js.analyze"} {
		e.enqueueOperation(ctx, a.ID, op, base, "safe", 80, "", nil, cfg)
	}
	e.enqueue(ctx, a.ID, model.AssessmentTask{Kind: "browser", Target: base, Priority: 82, PayloadJSON: mustJSON(map[string]any{"identity": in.IdentityA})}, cfg)
	for _, req := range e.contextRequests(in, base) {
		e.enqueueMapped(ctx, a.ID, req.URL, req.Method, req.Body, in, cfg, "context")
	}
	// Operator notes guide the run; they are not target evidence. Hypotheses are
	// created only from observed responses or supplied API/HAR/source material.
	return nil
}

func (e *Engine) Run(ctx context.Context, id string) (Status, error) {
	a, err := e.DB.GetAssessment(ctx, id)
	if err != nil {
		return Status{}, err
	}
	if a.Status == "cancelled" {
		return e.Status(ctx, id, 30)
	}
	if a.Status == "completed" {
		counts, _ := e.DB.AssessmentTaskCounts(ctx, id)
		if counts["queued"] == 0 && counts["running"] == 0 {
			return e.Status(ctx, id, 30)
		}
	}
	var cfg Config
	if json.Unmarshal([]byte(a.ConfigJSON), &cfg) != nil {
		cfg = DefaultConfig()
	}
	if cfg.Workers < 1 {
		cfg.Workers = 1
	}
	if cfg.Lease <= 0 {
		cfg.Lease = 2 * time.Minute
	}
	if cfg.MaxHypotheses < 1 {
		cfg.MaxHypotheses = 100
	}
	if cfg.NavigationFrontier < 1 {
		cfg.NavigationFrontier = 12
	}
	if cfg.PackPayloadBudget < 1 {
		cfg.PackPayloadBudget = 8
	}
	if cfg.MaxPivotsPerHyp < 1 {
		cfg.MaxPivotsPerHyp = 3
	}
	if cfg.StagnationWindow < 2 {
		cfg.StagnationWindow = 3
	}
	if cfg.DiscoveryTimeout <= 0 {
		cfg.DiscoveryTimeout = 75 * time.Second
	}
	e.resumeResearch(ctx, a, cfg)
	_ = e.DB.SetAssessmentState(ctx, id, "running", "map", "")
	e.event(ctx, id, "", "assessment.running", "workers started", map[string]any{"workers": cfg.Workers})
	runCtx := ctx
	var cancel context.CancelFunc
	if cfg.MaxDuration > 0 {
		runCtx, cancel = context.WithTimeout(ctx, cfg.MaxDuration)
		defer cancel()
	}
	var wg sync.WaitGroup
	for i := 0; i < cfg.Workers; i++ {
		wg.Add(1)
		go func(n int) { defer wg.Done(); e.worker(runCtx, id, fmt.Sprintf("worker-%d-%s", n, newID("w")), cfg) }(i + 1)
	}
	wg.Wait()
	// A cancellation may arrive while a worker is finishing its current
	// request. Preserve that terminal operator decision instead of overwriting
	// it with queue-closure completion.
	if current, getErr := e.DB.GetAssessment(context.Background(), id); getErr == nil && (current.Status == "cancelled" || current.Status == "paused") {
		return e.Status(context.Background(), id, 8)
	}
	if runCtx.Err() != nil {
		_ = e.DB.SetAssessmentState(context.Background(), id, "paused", "coordinate", mustJSON(map[string]any{"reason": runCtx.Err().Error()}))
		return e.Status(context.Background(), id, 30)
	}
	counts, _ := e.DB.AssessmentTaskCounts(ctx, id)
	state := "completed"
	if counts["failed"] > 0 {
		state = "completed_with_failures"
	}
	summary := mustJSON(map[string]any{"tasks": counts})
	_ = e.DB.SetAssessmentState(ctx, id, state, "report", summary)
	e.event(ctx, id, "", "assessment.completed", "assessment queue closed", map[string]any{"tasks": counts})
	return e.Status(ctx, id, 30)
}

func (e *Engine) worker(ctx context.Context, id, owner string, cfg Config) {
	defer func() { _ = e.DB.ReleaseAssessmentWorkerTasks(context.Background(), id, owner) }()
	for {
		if ctx.Err() != nil {
			return
		}
		a, err := e.DB.GetAssessment(ctx, id)
		if err != nil || a.Status == "cancelled" || a.Status == "paused" {
			return
		}
		t, ok, err := e.DB.ClaimAssessmentTask(ctx, id, owner, cfg.Lease)
		if err != nil {
			time.Sleep(30 * time.Millisecond)
			continue
		}
		if !ok {
			counts, _ := e.DB.AssessmentTaskCounts(ctx, id)
			if counts["queued"] == 0 && counts["running"] == 0 {
				return
			}
			time.Sleep(30 * time.Millisecond)
			continue
		}
		e.event(ctx, id, t.ID, "task.started", t.Kind+" "+t.Target, map[string]any{"attempt": t.Attempts, "owner": owner})
		stopLease := e.keepLease(ctx, t.ID, owner, cfg.Lease)
		taskCtx, cancelTask := e.cancellableTaskContext(ctx, id)
		result, status, procErr := e.executeTask(taskCtx, t, cfg)
		cancelTask()
		stopLease()
		if procErr != nil {
			if current, getErr := e.DB.GetAssessment(context.Background(), id); getErr == nil && (current.Status == "cancelled" || current.Status == "paused") {
				_ = e.DB.FinishAssessmentTask(context.Background(), t.ID, owner, "skipped", mustJSON(map[string]any{"reason": current.Status}))
				return
			}
			if e.handleExecutionError(ctx, t, owner, procErr) {
				continue
			}
			if t.Attempts > 0 {
				time.Sleep(time.Duration(minInt(t.Attempts, 4)) * 500 * time.Millisecond)
			}
			retried, retryErr := e.DB.RetryAssessmentTask(ctx, t.ID, owner, mustJSON(map[string]any{"error": procErr.Error()}))
			if retryErr != nil {
				e.event(context.Background(), id, t.ID, "task.commit_failed", retryErr.Error(), nil)
				continue
			}
			typ := "task.failed"
			if retried {
				typ = "task.retry"
			}
			e.event(ctx, id, t.ID, typ, procErr.Error(), nil)
			continue
		}
		if status == "" {
			status = "completed"
		}
		if err := e.DB.FinishAssessmentTask(ctx, t.ID, owner, status, mustJSON(result)); err != nil {
			e.event(context.Background(), id, t.ID, "task.commit_failed", err.Error(), nil)
			continue
		}
		e.event(ctx, id, t.ID, "task."+status, t.Kind+" "+status, result)
	}
}

// keepLease prevents long-running packs from being claimed twice. The database
// remains the source of truth, so a crashed worker still becomes recoverable.
func (e *Engine) keepLease(ctx context.Context, taskID, owner string, lease time.Duration) func() {
	if lease <= 0 {
		lease = 2 * time.Minute
	}
	interval := lease / 3
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}
	done := make(chan struct{})
	var once sync.Once
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case <-ticker.C:
				_ = e.DB.RenewAssessmentTaskLease(ctx, taskID, owner, lease)
			}
		}
	}()
	return func() { once.Do(func() { close(done) }) }
}

func (e *Engine) executeTask(ctx context.Context, t model.AssessmentTask, cfg Config) (map[string]any, string, error) {
	switch t.Kind {
	case "operation":
		var p struct {
			Operation, Profile string
			Params             map[string]string
		}
		if err := json.Unmarshal([]byte(t.PayloadJSON), &p); err != nil {
			return nil, "", err
		}
		opCtx := ctx
		var cancel context.CancelFunc
		if p.Operation == "surface.discover" && cfg.DiscoveryTimeout > 0 {
			opCtx, cancel = context.WithTimeout(ctx, cfg.DiscoveryTimeout)
			defer cancel()
		}
		maxItems := 250
		if p.Operation == "surface.discover" {
			maxItems = 5000
			if p.Params == nil {
				p.Params = map[string]string{}
			}
			// Cached run summaries cannot reconstruct the ranked asset frontier;
			// keep discovery cache-scoped to this assessment.
			p.Params["assessment_id"] = t.AssessmentID
		}
		stopProgress := e.operationProgress(opCtx, t.AssessmentID, t.ID, p.Operation, t.Target)
		cap, err := e.Core.Execute(opCtx, operation.Request{Operation: p.Operation, Target: t.Target, Profile: p.Profile, Params: p.Params, MaxItems: maxItems})
		stopProgress()
		discoveryTimedOut := opCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil
		if p.Operation == "surface.discover" && (discoveryTimedOut || err == nil && len(cap.HighValueObservations) == 0) {
			reason := "passive discovery returned no observations"
			if opCtx.Err() != nil {
				reason = "passive discovery timed out"
			}
			e.discoveryFallback(ctx, t, cfg, reason)
			return map[string]any{"operation": p.Operation, "capsule": cap, "degraded": true, "fallback": []string{"dns.resolve", "host.probe"}, "reason": reason}, "completed", nil
		}
		if err != nil {
			return map[string]any{"capsule": cap}, "", err
		}
		var ac Context
		if a, x := e.DB.GetAssessment(ctx, t.AssessmentID); x == nil {
			_ = json.Unmarshal([]byte(a.ContextJSON), &ac)
		}
		if p.Operation == "surface.discover" {
			selected := e.enqueueDiscoveryFrontier(ctx, t.AssessmentID, t.ID, &cap, cfg)
			_ = e.DB.UpsertAssessmentCoverage(ctx, model.AssessmentCoverage{AssessmentID: t.AssessmentID, Surface: "discovery", Target: t.Target, Technique: "surface.discover", State: "supported", Detail: fmt.Sprintf("%d assets discovered; %d selected for ranked frontier", cap.Summary["assets_discovered"], selected), Value: 95})
			e.event(ctx, t.AssessmentID, t.ID, "frontier.selected", "ranked discovery frontier selected", map[string]any{"discovered": cap.Summary["assets_discovered"], "selected": selected})
			return map[string]any{"operation": p.Operation, "capsule": cap, "frontier_selected": selected}, "completed", nil
		}
		if p.Operation == "host.probe" {
			e.handleProbeCapsule(ctx, t, &cap, ac, cfg)
			return map[string]any{"operation": p.Operation, "capsule": cap}, "completed", nil
		}
		for _, o := range cap.HighValueObservations {
			signalTarget := t.Target
			if (o.Type == "url" || o.Type == "endpoint" || o.Type == "route" || o.Type == "redirect") && e.Core.Scope.Check(o.Asset).Allowed {
				signalTarget = normalizeObserved(t.Target, o.Asset)
			}
			e.planResearch(ctx, t.AssessmentID, t.ID, researchSignal{Source: p.Operation, Type: o.Type, Target: signalTarget, Value: o.Asset, Confidence: o.Confidence}, ac, cfg)
			e.observe(ctx, t.AssessmentID, t.Target, o, ac, cfg)
		}
		return map[string]any{"operation": p.Operation, "capsule": cap}, "completed", nil
	case "browser":
		var p struct {
			Identity string `json:"identity"`
		}
		_ = json.Unmarshal([]byte(t.PayloadJSON), &p)
		actionID, err := e.beginBrowserAction(ctx, t, BrowserActionSpec{
			Intent: "explore_application_page", Actor: p.Identity, Primitive: ActionNavigate, Target: t.Target,
			Inputs: map[string]string{"navigation_frontier": fmt.Sprintf("%d", cfg.NavigationFrontier)},
		})
		if err != nil {
			return nil, "", err
		}
		r, err := e.Browser.Explore(ctx, t.Target, p.Identity)
		if err != nil {
			return nil, "", err
		}
		transitionID, err := e.finishBrowserAction(ctx, t, actionID, r)
		if err != nil {
			return nil, "", err
		}
		r.ActionID = actionID
		r.TransitionID = transitionID
		var ac Context
		if a, x := e.DB.GetAssessment(ctx, t.AssessmentID); x == nil {
			_ = json.Unmarshal([]byte(a.ContextJSON), &ac)
		}
		props := map[string]string{"assessment": t.AssessmentID, "browser": r.Mode}
		if r.Auth {
			props["auth_required"] = "1"
		}
		_, _ = e.Graph.IngestURL(ctx, r.URL, props)
		if r.Challenge {
			_ = e.DB.UpsertAssessmentCoverage(ctx, model.AssessmentCoverage{AssessmentID: t.AssessmentID, Surface: "browser", Target: t.Target, Technique: "bot_challenge", State: "blocked", Detail: "anti-automation challenge encountered; branch not expanded", Value: 80})
			e.event(ctx, t.AssessmentID, t.ID, "boundary.bot_challenge", "anti-automation challenge encountered", map[string]any{"target": t.Target})
			return map[string]any{"browser": r}, "blocked", nil
		}
		for _, redirect := range selectNavigationFrontier(r.Redirects, r.URL, 3, r.Requests) {
			e.ingestBrowserRequest(ctx, t, r, BrowserRequest{
				URL: redirect, Method: "GET", ResourceType: "Document", ResourceClass: ResourceRedirect,
				OriginatingPage: r.URL, Identity: p.Identity, AuthContext: p.Identity,
				PageState: r.DOMHash, DiscoveredBy: browserDiscoverySource(ResourceRedirect),
			}, ac, cfg)
			e.enqueueMapped(ctx, t.AssessmentID, redirect, "GET", "", ac, cfg, t.ID)
		}
		for _, request := range r.Requests {
			e.ingestBrowserRequest(ctx, t, r, request, ac, cfg)
			if request.GraphQLOperation != "" {
				e.planResearch(ctx, t.AssessmentID, t.ID, researchSignal{Source: "browser.network", Type: "graphql", Target: request.URL, Value: request.GraphQLOperation, Confidence: 0.95, Status: request.Status}, ac, cfg)
			}
		}
		for _, websocket := range r.WebSockets {
			e.ingestBrowserRequest(ctx, t, r, BrowserRequest{
				URL: websocket, Method: "GET", ResourceType: "WebSocket", ResourceClass: ResourceWebSocket,
				OriginatingPage: r.URL, Identity: p.Identity, AuthContext: p.Identity,
				PageState: r.DOMHash, DiscoveredBy: browserDiscoverySource(ResourceWebSocket),
			}, ac, cfg)
			_ = e.DB.UpsertAssessmentCoverage(ctx, model.AssessmentCoverage{AssessmentID: t.AssessmentID, Surface: "websocket", Target: websocket, Technique: "browser.cdp", State: "observed", Detail: "browser observed WebSocket handshake", Value: 85})
			e.planResearch(ctx, t.AssessmentID, t.ID, researchSignal{Source: "browser.network", Type: "websocket", Target: websocket, Value: websocket, Confidence: 0.9}, ac, cfg)
		}
		allLinks := append([]string(nil), r.Links...)
		r.Links = selectNavigationFrontier(r.Links, r.URL, cfg.NavigationFrontier, r.Requests)
		navigable := map[string]bool{}
		for _, link := range r.Links {
			navigable[normalizedNavigationURL(link)] = true
		}
		for _, link := range allLinks {
			e.enqueueMappedMode(ctx, t.AssessmentID, link, "GET", "", ac, cfg, t.ID, navigable[normalizedNavigationURL(link)])
		}
		base, _ := url.Parse(t.Target)
		for _, f := range r.Forms {
			target := f.Action
			if target == "" {
				target = t.Target
			} else if u, x := url.Parse(target); x == nil && base != nil {
				target = base.ResolveReference(u).String()
			}
			body := formBody(f.Fields)
			if strings.EqualFold(f.Method, "GET") {
				if u, x := url.Parse(target); x == nil {
					q := u.Query()
					for k := range f.Fields {
						q.Set(k, "ares")
					}
					u.RawQuery = q.Encode()
					target = u.String()
					body = ""
				}
			}
			e.enqueueMapped(ctx, t.AssessmentID, target, f.Method, body, ac, cfg, t.ID)
		}
		e.planResearch(ctx, t.AssessmentID, t.ID, researchSignal{Source: "browser", Type: "page", Target: r.URL, Value: strings.Join(r.ResearchHints, " "), Confidence: browserConfidence(r), Status: r.Status, Auth: r.Auth, Links: r.Links}, ac, cfg)
		return map[string]any{"browser": r}, "completed", nil
	case "replay":
		return e.executeReplay(ctx, t)
	case "authz_diff":
		return e.executeAuthzExperiment(ctx, t, cfg)
	case "attack":
		var m conductor.Mission
		if err := json.Unmarshal([]byte(t.PayloadJSON), &m); err != nil {
			return nil, "", err
		}
		var err error
		m, err = e.prepareMissionScience(ctx, t, m, cfg)
		if err != nil {
			return nil, "", fmt.Errorf("prepare scientific mission: %w", err)
		}
		r := conductor.ExecuteMission(ctx, e.Deps, m)
		e.recordAttackOutcome(ctx, t, m, r, cfg)
		if err := e.finalizeMissionScience(ctx, t, m, r); err != nil {
			return nil, "", fmt.Errorf("finalize scientific mission: %w", err)
		}
		if !r.OK {
			return map[string]any{"mission": r}, "", fmt.Errorf("%s", r.Error)
		}
		if r.FindingID != "" {
			if err := e.DB.LinkAssessmentFinding(ctx, t.AssessmentID, r.FindingID, t.ID); err != nil {
				return nil, "", err
			}
			e.event(ctx, t.AssessmentID, t.ID, "finding.linked", r.FindingID, map[string]any{"pack": m.Pack, "status": r.FindingStatus})
			if endpoint, err := e.Graph.IngestURL(ctx, m.Target, map[string]string{"assessment": t.AssessmentID}); err == nil {
				if finding, x := e.Graph.UpsertNode(ctx, "finding", r.FindingID, map[string]string{"pack": m.Pack, "status": "candidate"}, 100); x == nil {
					_ = e.Graph.Link(ctx, endpoint.ID, finding.ID, "produced_finding", map[string]string{"task": t.ID})
				}
			}
			e.enqueue(ctx, t.AssessmentID, model.AssessmentTask{Kind: "validate", Target: r.FindingID, Priority: 95, PayloadJSON: mustJSON(map[string]any{"finding_id": r.FindingID}), ParentID: t.ID}, cfg)
		}
		if r.BlockedOn != "" {
			return map[string]any{"mission": r}, "blocked", nil
		}
		return map[string]any{"mission": r}, "completed", nil
	case "research":
		return e.executeResearchTask(ctx, t, cfg)
	case "validate":
		var p struct {
			FindingID string `json:"finding_id"`
		}
		if err := json.Unmarshal([]byte(t.PayloadJSON), &p); err != nil {
			return nil, "", err
		}
		out, err := conductor.ProveLive(guard.WithPack(ctx, "validate.finding"), e.DB, e.Deps.Ex, e.Deps.Lab, p.FindingID)
		if err != nil {
			return nil, "", err
		}
		if err := e.persistScientificProof(ctx, t, p.FindingID, out); err != nil {
			return nil, "", err
		}
		return map[string]any{"validation": out}, "completed", nil
	default:
		return nil, "", fmt.Errorf("unknown assessment task kind %q", t.Kind)
	}
}

func (e *Engine) persistScientificProof(ctx context.Context, t model.AssessmentTask, findingID string, out map[string]any) error {
	claim, err := e.DB.GetClaimByFinding(ctx, findingID)
	if err != nil {
		if errors.Is(err, stdsql.ErrNoRows) {
			return nil
		}
		return err
	}
	rawProof, ok := out["proof"]
	if !ok {
		return fmt.Errorf("validation result for %s lacks proof bundle", findingID)
	}
	b, err := json.Marshal(rawProof)
	if err != nil {
		return err
	}
	var bundle validate.ProofBundle
	if err := json.Unmarshal(b, &bundle); err != nil {
		return err
	}
	status, relation := "incomplete", "challenged_by"
	if bundle.Proven {
		status, relation = "technically_established", "established_by"
		if bundle.CanValidate {
			status = "validated"
		}
	}
	evidenceIDs := []string{}
	if finding, findErr := e.DB.GetFinding(ctx, findingID); findErr == nil {
		evidenceIDs = finding.EvidenceIDs
	}
	proofID := stableScienceID("proof", findingID, t.ID)
	if err := e.DB.AddProof(ctx, model.Proof{
		ID: proofID, AssessmentID: t.AssessmentID, ClaimID: claim.ID, FindingID: findingID,
		ValidatorTaskID: t.ID, Status: status, ChecklistJSON: string(b), EvidenceJSON: mustJSON(evidenceIDs),
	}); err != nil {
		e.event(ctx, t.AssessmentID, t.ID, "proof.persist_failed", err.Error(), map[string]any{"finding_id": findingID})
		return err
	}
	confidence := 0.7
	if bundle.Proven {
		confidence = 1
	}
	if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{AssessmentID: t.AssessmentID, SrcKind: "claim", SrcID: claim.ID, Relation: relation, DstKind: "proof", DstID: proofID, Confidence: confidence, Source: "conductor.ProveLive", EvidenceJSON: mustJSON(evidenceIDs)}); err != nil {
		return err
	}
	if err := e.DB.AddScientificEdge(ctx, model.ScientificEdge{AssessmentID: t.AssessmentID, SrcKind: "proof", SrcID: proofID, Relation: "reported_as", DstKind: "finding", DstID: findingID, Confidence: confidence, Source: "validate.EvaluateProof", EvidenceJSON: mustJSON(evidenceIDs)}); err != nil {
		return err
	}
	return nil
}

func (e *Engine) operationProgress(ctx context.Context, assessmentID, taskID, op, target string) func() {
	done := make(chan struct{})
	var once sync.Once
	started := time.Now()
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case <-ticker.C:
				e.event(context.Background(), assessmentID, taskID, "operation.progress", op+" still running", map[string]any{"target": target, "elapsed_ms": time.Since(started).Milliseconds()})
			}
		}
	}()
	return func() { once.Do(func() { close(done) }) }
}

func (e *Engine) discoveryFallback(ctx context.Context, t model.AssessmentTask, cfg Config, reason string) {
	e.enqueueOperation(ctx, t.AssessmentID, "dns.resolve", t.Target, "passive", 360, t.ID, nil, cfg)
	e.enqueueOperation(ctx, t.AssessmentID, "host.probe", t.Target, "safe", 355, t.ID, nil, cfg)
	_ = e.DB.UpsertAssessmentCoverage(ctx, model.AssessmentCoverage{AssessmentID: t.AssessmentID, Surface: "discovery", Target: t.Target, Technique: "surface.discover", State: "degraded", Detail: reason, Value: 40})
	e.event(ctx, t.AssessmentID, t.ID, "discovery.fallback", reason, map[string]any{"next": []string{"dns.resolve", "host.probe"}})
}

func (e *Engine) observe(ctx context.Context, id, parent string, o operation.Observation, in Context, cfg Config) {
	v := normalizeObserved(parent, o.Asset)
	if v == "" || !e.Core.Scope.Check(v).Allowed {
		return
	}
	if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
		_, _ = e.Graph.IngestURL(ctx, v, map[string]string{"source": o.Type})
		e.enqueueMappedMode(ctx, id, v, "GET", "", in, cfg, o.Type, documentNavigationEligible(v, nil))
		return
	}
	if o.Type == "subdomain" || o.Type == "domain" {
		e.enqueueOperation(ctx, id, "host.probe", v, "safe", 75, "", nil, cfg)
		e.enqueueMapped(ctx, id, "https://"+v, "GET", "", in, cfg, o.Type)
	}
}

func (e *Engine) enqueueMapped(ctx context.Context, id, target, method, body string, in Context, cfg Config, parent string) {
	e.enqueueMappedMode(ctx, id, target, method, body, in, cfg, parent, true)
}

func (e *Engine) enqueueMappedMode(ctx context.Context, id, target, method, body string, in Context, cfg Config, parent string, allowNavigation bool) {
	if !e.Core.Scope.Check(target).Allowed {
		return
	}
	if !e.withinAssessmentRoot(ctx, id, target, parent == "operator-steer" || parent == "context") {
		e.event(ctx, id, "", "target.host_boundary", "cross-host target requires explicit steering", map[string]any{"target": target})
		return
	}
	_, _ = e.Graph.IngestURL(ctx, target, nil)
	if isStaticTarget(target) {
		return
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = "GET"
	}
	// A browser task is a navigation, so only navigable request methods may
	// create one. API/form POSTs and OpenAPI mutations must retain their actual
	// method instead of being silently converted to a top-level GET.
	if allowNavigation && (method == "GET" || method == "HEAD") {
		e.enqueue(ctx, id, model.AssessmentTask{Kind: "browser", Target: target, Priority: 70, PayloadJSON: mustJSON(map[string]any{"identity": in.IdentityA}), ParentID: parent}, cfg)
	}
	if !e.intrusivePacksAllowed() || !shouldPlanMissions(target, method, body) {
		return
	}
	for _, m := range PlanMissions(target, method, body) {
		if m.Pack == "authz.bola" && (in.IdentityA == "" || in.IdentityB == "") {
			continue
		}
		m.IdentityA = in.IdentityA
		m.IdentityB = in.IdentityB
		m.MaxPayloads = cfg.PackPayloadBudget
		e.enqueue(ctx, id, model.AssessmentTask{Kind: "attack", Target: target, Priority: missionPriority(m.Pack), PayloadJSON: mustJSON(m), ParentID: parent}, cfg)
	}
}

func (e *Engine) intrusivePacksAllowed() bool {
	if e == nil || e.Core == nil {
		return false
	}
	for _, risk := range e.Core.Policy.AllowedRisks {
		if risk == model.RiskIntrusive {
			return true
		}
	}
	return false
}

func (e *Engine) withinAssessmentRoot(ctx context.Context, id, target string, explicit bool) bool {
	if explicit {
		return true
	}
	a, err := e.DB.GetAssessment(ctx, id)
	if err != nil {
		return false
	}
	targetURL, err := url.Parse(target)
	if err != nil || targetURL.Hostname() == "" {
		return false
	}
	if !strings.Contains(a.Target, "://") {
		root := strings.TrimPrefix(strings.ToLower(a.Target), "*.")
		host := strings.ToLower(targetURL.Hostname())
		return host == root || strings.HasSuffix(host, "."+root)
	}
	rootURL, err := url.Parse(a.Target)
	return err == nil && strings.EqualFold(rootURL.Hostname(), targetURL.Hostname())
}

func isStaticTarget(target string) bool {
	u, err := url.Parse(target)
	if err != nil {
		return false
	}
	ext := strings.ToLower(filepath.Ext(u.Path))
	switch ext {
	case ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif", ".woff", ".woff2", ".ttf", ".eot", ".mp3", ".mp4", ".webm", ".pdf", ".zip", ".gz", ".tar":
		return true
	default:
		return false
	}
}

func (e *Engine) enqueueOperation(ctx context.Context, id, op, target, profile string, priority int, parent string, params map[string]string, cfg Config) {
	e.enqueue(ctx, id, model.AssessmentTask{Kind: "operation", Target: target, Priority: priority, PayloadJSON: mustJSON(map[string]any{"operation": op, "profile": profile, "params": params}), ParentID: parent}, cfg)
}

func (e *Engine) enqueue(ctx context.Context, id string, t model.AssessmentTask, cfg Config) bool {
	t.ID = newID("task")
	t.AssessmentID = id
	t.Status = "queued"
	t.ResultJSON = "{}"
	t.MaxAttempts = 3
	t.DedupKey = assessmentTaskDedup(t)
	// Reserve capacity for hypotheses, attacks, and proof instead of allowing
	// passive discovery to consume the entire assessment budget.
	kindCounts, _ := e.DB.AssessmentTaskKindCounts(ctx, id)
	categoryCap := cfg.MaxTasks
	switch t.Kind {
	case "operation":
		categoryCap = maxInt(8, cfg.MaxTasks*50/100)
	case "browser":
		categoryCap = maxInt(6, cfg.MaxTasks*25/100)
	case "replay":
		categoryCap = maxInt(8, cfg.MaxTasks*25/100)
	case "authz_diff":
		categoryCap = maxInt(5, cfg.MaxTasks*10/100)
	case "attack":
		categoryCap = maxInt(8, cfg.MaxTasks*30/100)
	}
	protected := t.Kind == "research" || t.Kind == "validate" || strings.HasPrefix(t.ParentID, "hyp_")
	if !protected && kindCounts[t.Kind] >= categoryCap {
		e.event(ctx, id, "", "budget.category", "task category budget reached: "+t.Kind, map[string]any{"kind": t.Kind, "max": categoryCap})
		return false
	}
	ok, budgetReached, evictedID, err := e.DB.EnqueueAssessmentTaskPrioritized(ctx, t, cfg.MaxTasks)
	if budgetReached {
		e.event(ctx, id, "", "budget.tasks", "task budget reached", map[string]any{"max": cfg.MaxTasks})
		return false
	}
	if err != nil {
		e.event(ctx, id, "", "task.enqueue_failed", err.Error(), map[string]any{"kind": t.Kind, "target": t.Target})
		return false
	}
	if ok {
		if evictedID != "" {
			e.event(ctx, id, t.ID, "task.evicted", "higher-value work replaced a queued task", map[string]any{"evicted_task": evictedID, "replacement": t.ID, "priority": t.Priority})
		}
		e.event(ctx, id, t.ID, "task.queued", t.Kind+" "+t.Target, map[string]any{"priority": t.Priority})
	}
	return ok
}

func assessmentTaskDedup(t model.AssessmentTask) string {
	switch t.Kind {
	case "browser":
		return dedup(t.Kind, requestShape(t.Target))
	case "replay":
		var p replayTaskPayload
		if json.Unmarshal([]byte(t.PayloadJSON), &p) == nil {
			return dedup(t.Kind, strings.ToUpper(p.Request.Method), requestShape(p.Request.URL), p.Request.Identity)
		}
	case "authz_diff":
		var p authzExperimentPayload
		if json.Unmarshal([]byte(t.PayloadJSON), &p) == nil {
			return dedup(t.Kind, strings.ToUpper(p.Request.Method), requestShape(p.Request.URL), p.Request.GraphQLOperation, p.IdentityA, p.IdentityB)
		}
	case "attack":
		var m conductor.Mission
		if json.Unmarshal([]byte(t.PayloadJSON), &m) == nil {
			paramKey := m.Param
			if m.Where == "path" {
				paramKey = "{path-slot}"
			}
			return dedup(t.Kind, m.Pack, strings.ToUpper(m.Method), requestShape(m.Target), paramKey, m.Where)
		}
	}
	return dedup(t.Kind, t.Target, t.PayloadJSON)
}

func requestShape(target string) string {
	u, err := url.Parse(target)
	if err != nil {
		return target
	}
	q := u.Query()
	for k := range q {
		q[k] = []string{"{value}"}
	}
	u.RawQuery = q.Encode()
	parts := strings.Split(u.Path, "/")
	for i, part := range parts {
		if numericPathSegmentRe.MatchString(part) || uuidPathSegmentRe.MatchString(part) {
			parts[i] = "{id}"
		}
	}
	u.Path = strings.Join(parts, "/")
	u.Fragment = ""
	return u.String()
}

var numericPathSegmentRe = regexp.MustCompile(`^[0-9]{1,20}$`)
var uuidPathSegmentRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (e *Engine) Status(ctx context.Context, id string, eventLimit int) (Status, error) {
	return e.StatusSince(ctx, id, eventLimit, 0)
}

// StatusSince returns a compact snapshot plus an optional event delta. Full
// hypothesis evidence remains available through `assessment research`.
func (e *Engine) StatusSince(ctx context.Context, id string, eventLimit int, after int64) (Status, error) {
	a, err := e.DB.GetAssessment(ctx, id)
	if err != nil {
		return Status{}, err
	}
	counts, err := e.DB.AssessmentTaskCounts(ctx, id)
	if err != nil {
		return Status{}, err
	}
	s := Status{ID: a.ID, Target: a.Target, State: a.Status, Phase: a.Phase, Tasks: counts}
	s.HypothesisCounts, _ = e.DB.ResearchHypothesisCounts(ctx, id)
	hyps, _ := e.DB.ListResearchHypotheses(ctx, id, "", 5)
	for _, h := range hyps {
		s.Hypotheses = append(s.Hypotheses, map[string]any{"id": h.ID, "kind": h.Kind, "target": h.Target, "status": h.Status, "score": h.Score})
	}
	coverage, _ := e.DB.ListAssessmentCoverage(ctx, id, "", 2000)
	s.Coverage = len(coverage)
	fs, _ := e.DB.ListAssessmentFindings(ctx, id)
	for _, f := range fs {
		s.Findings = append(s.Findings, map[string]any{"id": f.ID, "title": f.Title, "status": f.Status, "severity": f.Severity, "asset": f.Asset, "confidence": f.Confidence, "tags": f.Tags})
	}
	if eventLimit < 0 {
		eventLimit = 0
	}
	if eventLimit > 20 {
		eventLimit = 20
	}
	s.EventCounts, _ = e.DB.AssessmentEventCounts(ctx, id)
	var events []model.AssessmentEvent
	if eventLimit > 0 {
		events, _ = e.DB.ListAssessmentEvents(ctx, id, after, eventLimit)
	}
	for _, v := range events {
		s.Events = append(s.Events, map[string]any{"seq": v.Seq, "type": v.Type, "message": v.Message})
		if v.Seq > s.LastEventSeq {
			s.LastEventSeq = v.Seq
		}
	}
	s.Summary = fmt.Sprintf("%s/%s queued=%d running=%d completed=%d blocked=%d failed=%d findings=%d hypotheses=open:%d supported:%d rejected:%d coverage=%d", s.State, s.Phase, counts["queued"], counts["running"], counts["completed"], counts["blocked"], counts["failed"], len(s.Findings), s.HypothesisCounts["open"], s.HypothesisCounts["supported"], s.HypothesisCounts["rejected"]+s.HypothesisCounts["exhausted"], s.Coverage)
	return s, nil
}

func (e *Engine) Cancel(ctx context.Context, id string) error {
	if _, err := e.DB.GetAssessment(ctx, id); err != nil {
		return err
	}
	e.event(ctx, id, "", "assessment.cancelled", "cancel requested", nil)
	return e.DB.SetAssessmentState(ctx, id, "cancelled", "stopped", "")
}

func (e *Engine) Steer(ctx context.Context, id, target, notes string) (Status, error) {
	a, err := e.DB.GetAssessment(ctx, id)
	if err != nil {
		return Status{}, err
	}
	var in Context
	_ = json.Unmarshal([]byte(a.ContextJSON), &in)
	var cfg Config
	if json.Unmarshal([]byte(a.ConfigJSON), &cfg) != nil {
		cfg = DefaultConfig()
	}
	if notes != "" {
		in.Notes = strings.TrimSpace(in.Notes + "\n" + notes)
		if err := e.DB.UpdateAssessmentContext(ctx, id, mustJSON(in)); err != nil {
			return Status{}, err
		}
	}
	if target != "" {
		if !e.Core.Scope.Check(target).Allowed {
			return Status{}, fmt.Errorf("steer target is out of scope")
		}
		e.enqueueMapped(ctx, id, target, "GET", "", in, cfg, "operator-steer")
		_ = e.DB.SetAssessmentState(ctx, id, "paused", "coordinate", "")
	}
	e.event(ctx, id, "", "assessment.steered", notes, map[string]any{"target": target})
	return e.Status(ctx, id, 30)
}

func (e *Engine) event(ctx context.Context, id, task, typ, msg string, data any) {
	if strings.HasPrefix(typ, "budget.") {
		if exists, err := e.DB.AssessmentEventExists(ctx, id, typ, msg); err == nil && exists {
			return
		}
	}
	_ = e.DB.AddAssessmentEvent(ctx, model.AssessmentEvent{AssessmentID: id, TaskID: task, Type: typ, Message: msg, DataJSON: mustJSON(data)})
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

type mappedRequest struct {
	Method string
	URL    string
	Body   string
}

func (e *Engine) contextRequests(in Context, base string) []mappedRequest {
	seen := map[string]bool{}
	var out []mappedRequest
	add := func(method, v, body string) {
		v = normalizeObserved(base, v)
		if method == "" {
			method = "GET"
		}
		key := strings.ToUpper(method) + "\x00" + v + "\x00" + body
		if v != "" && !seen[key] && e.Core.Scope.Check(v).Allowed {
			seen[key] = true
			out = append(out, mappedRequest{Method: strings.ToUpper(method), URL: v, Body: body})
		}
	}
	if in.HARPath != "" {
		if es, err := har.Load(in.HARPath, 200); err == nil {
			for _, x := range es {
				add(x.Method, x.URL, requestShapeBody(x.Params, x.PostMIME))
			}
		}
	}
	if in.APIPath != "" {
		for _, req := range openAPIRequests(in.APIPath, base) {
			add(req.Method, req.URL, req.Body)
		}
	}
	for _, path := range []string{in.SourcePath} {
		if path == "" {
			continue
		}
		_ = filepath.WalkDir(path, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return nil
			}
			if len(out) > 200 {
				return filepath.SkipAll
			}
			b, x := os.ReadFile(p)
			if x != nil || len(b) > 2<<20 {
				return nil
			}
			for _, m := range urlTextRe.FindAllString(string(b), 200) {
				add("GET", m, "")
			}
			for _, m := range routeTextRe.FindAllString(string(b), 200) {
				add("GET", m, "")
			}
			return nil
		})
	}
	return out
}

var urlTextRe = regexp.MustCompile(`https?://[A-Za-z0-9._:-]+(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?`)
var routeTextRe = regexp.MustCompile(`/(?:api|v[0-9]+|graphql|oauth|auth|rest|rpc|internal|admin)/[A-Za-z0-9._~:/?&=%{}-]*`)

func requestShapeBody(params []string, mime string) string {
	if len(params) == 0 {
		return ""
	}
	if strings.Contains(strings.ToLower(mime), "json") {
		m := map[string]string{}
		for _, p := range params {
			m[p] = "ares"
		}
		b, _ := json.Marshal(m)
		return string(b)
	}
	v := url.Values{}
	for _, p := range params {
		v.Set(p, "ares")
	}
	return v.Encode()
}

func openAPIRequests(path, base string) []mappedRequest {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc map[string]any
	if yaml.Unmarshal(b, &doc) != nil {
		return nil
	}
	origin := base
	if u, e := url.Parse(base); e == nil && u.Hostname() != "" {
		u.Path = ""
		u.RawQuery = ""
		u.Fragment = ""
		origin = u.String()
	}
	if servers, ok := doc["servers"].([]any); ok {
		for _, raw := range servers {
			if m, ok := raw.(map[string]any); ok {
				if v, ok := m["url"].(string); ok && strings.HasPrefix(v, "http") {
					origin = v
					break
				}
			}
		}
	}
	var out []mappedRequest
	if paths, ok := doc["paths"].(map[string]any); ok {
		for p, rawItem := range paths {
			item, _ := rawItem.(map[string]any)
			for method, rawOperation := range item {
				method = strings.ToUpper(method)
				if !isHTTPMethod(method) {
					continue
				}
				target := resolveOpenAPIPath(origin, p)
				operation, _ := rawOperation.(map[string]any)
				params := append(parameterSpecs(item["parameters"]), parameterSpecs(operation["parameters"])...)
				q := url.Values{}
				for _, spec := range params {
					name, _ := spec["name"].(string)
					where, _ := spec["in"].(string)
					if name == "" {
						continue
					}
					if where == "path" {
						target = strings.ReplaceAll(target, "{"+name+"}", "1")
						target = strings.ReplaceAll(target, url.PathEscape("{"+name+"}"), "1")
					} else if where == "query" {
						q.Set(name, "ares")
					}
				}
				if len(q) > 0 {
					u, _ := url.Parse(target)
					u.RawQuery = q.Encode()
					target = u.String()
				}
				out = append(out, mappedRequest{Method: method, URL: target, Body: openAPIRequestBody(operation)})
			}
		}
	}
	return append([]mappedRequest{{Method: "GET", URL: origin}}, out...)
}

func resolveOpenAPIPath(origin, path string) string {
	u, err := url.Parse(origin)
	if err != nil {
		return path
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/" + strings.TrimLeft(path, "/")
	u.RawQuery = ""
	u.Fragment = ""
	return u.String()
}

func isHTTPMethod(v string) bool {
	switch v {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return true
	default:
		return false
	}
}

func parameterSpecs(v any) []map[string]any {
	items, _ := v.([]any)
	out := make([]map[string]any, 0, len(items))
	for _, item := range items {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func openAPIRequestBody(operation map[string]any) string {
	rb, _ := operation["requestBody"].(map[string]any)
	content, _ := rb["content"].(map[string]any)
	for mime, rawMedia := range content {
		media, _ := rawMedia.(map[string]any)
		schema, _ := media["schema"].(map[string]any)
		props, _ := schema["properties"].(map[string]any)
		if len(props) == 0 {
			continue
		}
		names := make([]string, 0, len(props))
		for name := range props {
			names = append(names, name)
		}
		return requestShapeBody(names, mime)
	}
	return ""
}

func targetForms(t string) (string, string) {
	if !strings.Contains(t, "://") {
		return t, "https://" + t
	}
	u, err := url.Parse(t)
	if err != nil {
		return "", t
	}
	return u.Hostname(), t
}
func normalizeObserved(parent, v string) string {
	v = strings.TrimSpace(strings.Split(v, " → ")[0])
	if v == "" {
		return ""
	}
	if strings.HasPrefix(v, "/") {
		if b, e := url.Parse(parent); e == nil {
			if r, x := url.Parse(v); x == nil {
				return b.ResolveReference(r).String()
			}
		}
	}
	if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
		return v
	}
	if !strings.ContainsAny(v, " \t\n") && strings.Contains(v, ".") {
		return v
	}
	return ""
}
func formBody(fields map[string]string) string {
	v := url.Values{}
	for k, x := range fields {
		if x == "" {
			x = "ares"
		}
		v.Set(k, x)
	}
	return v.Encode()
}
func missionPriority(pack string) int {
	switch {
	case strings.Contains(pack, "cmd") || strings.Contains(pack, "ssti"):
		return 75
	case strings.Contains(pack, "sqli") || strings.Contains(pack, "ssrf") || strings.Contains(pack, "authz"):
		return 70
	default:
		return 60
	}
}
func dedup(parts ...string) string {
	var h uint64 = 1469598103934665603
	for _, p := range parts {
		for i := 0; i < len(p); i++ {
			h ^= uint64(p[i])
			h *= 1099511628211
		}
	}
	return fmt.Sprintf("%016x", h)
}
func newID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}
func mustJSON(v any) string {
	if v == nil {
		return "{}"
	}
	b, _ := json.Marshal(v)
	return string(b)
}
