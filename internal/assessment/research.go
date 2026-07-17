package assessment

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pratik90908/ARES/internal/conductor"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/research"
)

type researchSignal = research.Signal

func (e *Engine) planResearch(ctx context.Context, assessmentID, parent string, sig researchSignal, in Context, cfg Config) {
	if sig.Target == "" {
		return
	}
	counts, _ := e.DB.ResearchHypothesisCounts(ctx, assessmentID)
	total := 0
	for _, n := range counts {
		total += n
	}
	if total >= cfg.MaxHypotheses {
		e.event(ctx, assessmentID, parent, "budget.hypotheses", "hypothesis budget reached", map[string]any{"max": cfg.MaxHypotheses})
		return
	}
	coverageRows, _ := e.DB.ListAssessmentCoverage(ctx, assessmentID, "", 1000)
	coverage := make([]research.Coverage, 0, len(coverageRows))
	for _, c := range coverageRows {
		coverage = append(coverage, research.Coverage{Surface: c.Surface, Target: c.Target, Technique: c.Technique, State: c.State, Value: c.Value})
	}
	plans := research.Plan(sig, in.SourcePath != "", coverage)
	for _, plan := range plans {
		if total >= cfg.MaxHypotheses {
			break
		}
		evidence, _ := json.Marshal(map[string]any{"signals": plan.Evidence, "proof_plan": plan.ProofPlan})
		actions, _ := json.Marshal(plan.Actions)
		dedupKey := researchDedup(plan.Kind, plan.Target)
		h := model.ResearchHypothesis{
			ID: newID("hyp"), AssessmentID: assessmentID, ParentID: parent,
			Kind: plan.Kind, Surface: plan.Surface, Target: plan.Target,
			Title: plan.Title, Status: "open", Rationale: plan.Rationale,
			Score: plan.Score, Confidence: plan.Confidence,
			EvidenceJSON: string(evidence), NextActionsJSON: string(actions), MaxAttempts: cfg.MaxPivotsPerHyp,
		}
		stored, created, err := e.DB.UpsertResearchHypothesis(ctx, h, dedupKey)
		if err != nil {
			e.event(ctx, assessmentID, parent, "hypothesis.persist_failed", err.Error(), map[string]any{"kind": plan.Kind})
			continue
		}
		if !created {
			continue
		}
		total++
		e.event(ctx, assessmentID, parent, "hypothesis.created", stored.Title, map[string]any{
			"id": stored.ID, "kind": stored.Kind, "surface": stored.Surface, "score": stored.Score,
			"confidence": stored.Confidence, "why": stored.Rationale, "proof_plan": plan.ProofPlan,
		})
		limit := cfg.MaxPivotsPerHyp
		if limit > len(plan.Actions) {
			limit = len(plan.Actions)
		}
		queuedActions := 0
		blockedOn := ""
		for _, action := range plan.Actions[:limit] {
			if action.Kind == "attack" && !e.intrusivePacksAllowed() {
				blockedOn = "policy_intrusive"
				continue
			}
			if action.Name == "authz.bola" && (in.IdentityA == "" || in.IdentityB == "") {
				blockedOn = "needs_dual_identity"
				continue
			}
			if e.enqueueResearchAction(ctx, assessmentID, stored.ID, action, in, cfg) {
				queuedActions++
			}
		}
		if len(plan.Actions) > 0 && queuedActions == 0 {
			if blockedOn == "" {
				blockedOn = "queue_capacity"
			}
			_ = e.DB.SetResearchHypothesisState(ctx, stored.ID, "blocked", mustJSON(map[string]any{"blocked_on": blockedOn}), -5)
			e.event(ctx, assessmentID, stored.ID, "hypothesis.blocked", "research prerequisite unavailable: "+blockedOn, map[string]any{"actions": len(plan.Actions)})
		}
	}
}

func (e *Engine) enqueueResearchAction(ctx context.Context, assessmentID, hypothesisID string, action research.Action, in Context, cfg Config) bool {
	queued := false
	switch action.Kind {
	case "operation":
		if action.Name == "js.analyze" && (strings.HasPrefix(strings.ToLower(action.Target), "ws://") || strings.HasPrefix(strings.ToLower(action.Target), "wss://")) {
			// The CDP collector already recorded this persistent protocol. Feeding
			// a WebSocket URL to the HTTP-only JS analyzer is an invalid action.
			return false
		}
		if action.Name == "dns.resolve" && strings.Contains(action.Target, "://") {
			if u, err := url.Parse(action.Target); err == nil {
				action.Target = u.Hostname()
			}
		}
		queued = e.enqueue(ctx, assessmentID, model.AssessmentTask{Kind: "operation", Target: action.Target, Priority: action.Priority, PayloadJSON: mustJSON(map[string]any{"operation": action.Name, "profile": "safe", "params": action.Params, "hypothesis_id": hypothesisID}), ParentID: hypothesisID}, cfg)
	case "browser":
		if e.Core.Scope.Check(action.Target).Allowed && e.withinAssessmentRoot(ctx, assessmentID, action.Target, false) {
			queued = e.enqueue(ctx, assessmentID, model.AssessmentTask{Kind: "browser", Target: action.Target, Priority: action.Priority, PayloadJSON: mustJSON(map[string]any{"identity": in.IdentityA, "hypothesis_id": hypothesisID}), ParentID: hypothesisID}, cfg)
		}
	case "attack":
		if !e.intrusivePacksAllowed() {
			return false
		}
		m := conductor.Mission{Pack: action.Name, Target: action.Target, Method: "GET", Stage: "hypothesis", IdentityA: in.IdentityA, IdentityB: in.IdentityB, MaxPayloads: cfg.PackPayloadBudget}
		queued = e.enqueue(ctx, assessmentID, model.AssessmentTask{Kind: "attack", Target: action.Target, Priority: action.Priority, PayloadJSON: mustJSON(m), ParentID: hypothesisID}, cfg)
	case "research":
		queued = e.enqueue(ctx, assessmentID, model.AssessmentTask{Kind: "research", Target: action.Target, Priority: action.Priority, PayloadJSON: mustJSON(map[string]any{"action": action.Name, "params": action.Params, "hypothesis_id": hypothesisID}), ParentID: hypothesisID}, cfg)
	}
	if queued {
		e.event(ctx, assessmentID, hypothesisID, "pivot.queued", action.Name+" "+action.Target, map[string]any{"kind": action.Kind, "priority": action.Priority, "why": action.Reason})
	}
	return queued
}

func (e *Engine) executeResearchTask(ctx context.Context, t model.AssessmentTask, cfg Config) (map[string]any, string, error) {
	var p struct {
		Action       string            `json:"action"`
		Params       map[string]string `json:"params"`
		HypothesisID string            `json:"hypothesis_id"`
	}
	if err := json.Unmarshal([]byte(t.PayloadJSON), &p); err != nil {
		return nil, "", err
	}
	a, err := e.DB.GetAssessment(ctx, t.AssessmentID)
	if err != nil {
		return nil, "", err
	}
	var in Context
	_ = json.Unmarshal([]byte(a.ContextJSON), &in)
	switch p.Action {
	case "source.correlate":
		if in.SourcePath == "" {
			e.event(ctx, t.AssessmentID, p.HypothesisID, "hypothesis.blocked", "source correlation needs --source", map[string]any{"target": t.Target})
			_ = e.DB.UpsertAssessmentCoverage(ctx, model.AssessmentCoverage{AssessmentID: t.AssessmentID, Surface: "source", Target: t.Target, Technique: "source_deployment", State: "blocked", Detail: "no source path supplied", Value: 20})
			return map[string]any{"blocked_on": "needs_source", "next": "resume or steer with a local source tree"}, "blocked", nil
		}
		result, err := correlateSource(ctx, in.SourcePath, t.Target, p.Params["theme"])
		if err != nil {
			return nil, "", err
		}
		state := "rejected"
		delta := -10
		if len(result.Matches) >= 2 {
			state, delta = "supported", 20
		}
		if p.HypothesisID != "" {
			_ = e.DB.SetResearchHypothesisState(ctx, p.HypothesisID, state, mustJSON(result), delta)
		}
		_ = e.DB.UpsertAssessmentCoverage(ctx, model.AssessmentCoverage{AssessmentID: t.AssessmentID, Surface: "source", Target: t.Target, Technique: "source_deployment", State: state, Detail: fmt.Sprintf("%d matched files, %d routes", len(result.Matches), len(result.Routes)), Value: 90})
		for _, route := range result.Routes {
			e.enqueueMapped(ctx, t.AssessmentID, route, "GET", "", in, cfg, p.HypothesisID)
		}
		if e.Deps.Mem != nil {
			_, _ = e.Deps.Mem.Put("hypothesis", p.Action, state, t.Target)
		}
		e.event(ctx, t.AssessmentID, p.HypothesisID, "hypothesis."+state, p.Action, map[string]any{"matches": len(result.Matches), "routes": len(result.Routes)})
		return map[string]any{"correlation": result, "hypothesis_state": state}, "completed", nil
	default:
		return nil, "", fmt.Errorf("unknown research action %q", p.Action)
	}
}

func (e *Engine) recordAttackOutcome(ctx context.Context, t model.AssessmentTask, m conductor.Mission, r conductor.MissionResult, cfg Config) {
	state, detail, value := "no_signal", r.Skipped, 25
	if r.FindingID != "" {
		state, detail, value = "supported", r.FindingID, 100
	} else if r.BlockedOn != "" {
		state, detail, value = "blocked", r.BlockedOn, 20
	} else if !r.OK {
		state, detail, value = "failed", r.Error, 10
	}
	_ = e.DB.UpsertAssessmentCoverage(ctx, model.AssessmentCoverage{AssessmentID: t.AssessmentID, Surface: "attack", Target: m.Target, Technique: m.Pack, State: state, Detail: detail, Value: value})
	if strings.HasPrefix(t.ParentID, "hyp_") && r.FindingID != "" {
		_ = e.DB.SetResearchHypothesisState(ctx, t.ParentID, "supported", mustJSON(map[string]any{"finding_id": r.FindingID, "pack": m.Pack}), 30)
		e.event(ctx, t.AssessmentID, t.ParentID, "hypothesis.supported", "finding "+r.FindingID, map[string]any{"pack": m.Pack})
	} else if strings.HasPrefix(t.ParentID, "hyp_") {
		h, err := e.DB.GetResearchHypothesis(ctx, t.ParentID)
		if err == nil {
			hypState, delta := "testing", -2
			if h.Attempts+1 >= h.MaxAttempts && r.BlockedOn == "" {
				hypState, delta = "exhausted", -15
			}
			_ = e.DB.SetResearchHypothesisState(ctx, t.ParentID, hypState, mustJSON(map[string]any{"pack": m.Pack, "state": state, "detail": detail}), delta)
			if hypState == "exhausted" {
				e.event(ctx, t.AssessmentID, t.ParentID, "hypothesis.exhausted", h.Title, map[string]any{"attempts": h.Attempts + 1, "last_pack": m.Pack})
			}
		}
	}
	if r.FindingID != "" || r.BlockedOn != "" {
		return
	}
	attempts, _ := e.DB.CountAssessmentTasksLike(ctx, t.AssessmentID, "attack", `"pack":"`+m.Pack+`"`)
	if attempts+1 < cfg.StagnationWindow {
		return
	}
	_ = e.DB.UpsertAssessmentCoverage(ctx, model.AssessmentCoverage{AssessmentID: t.AssessmentID, Surface: "attack", Target: m.Target, Technique: m.Pack, State: "exhausted", Detail: fmt.Sprintf("%d completed attempts without a promoted finding", attempts+1), Value: 85})
	changed, _ := e.DB.AdjustQueuedTaskPriority(ctx, t.AssessmentID, `"pack":"`+m.Pack+`"`, -250)
	e.event(ctx, t.AssessmentID, t.ID, "budget.reallocated", "deprioritized exhausted pack "+m.Pack, map[string]any{"attempts": attempts + 1, "queued_changed": changed, "delta": -250})
	if e.Deps.Mem != nil {
		_, _ = e.Deps.Mem.Put("rejected_hypothesis", m.Pack, "no promoted finding after repeated attempts", m.Target)
	}
}

func (e *Engine) resumeResearch(ctx context.Context, a model.Assessment, cfg Config) {
	var in Context
	_ = json.Unmarshal([]byte(a.ContextJSON), &in)
	hyps, _ := e.DB.ListResearchHypotheses(ctx, a.ID, "open", cfg.MaxHypotheses)
	resumed := 0
	for _, h := range hyps {
		if h.Attempts >= h.MaxAttempts {
			continue
		}
		var actions []research.Action
		if json.Unmarshal([]byte(h.NextActionsJSON), &actions) != nil {
			continue
		}
		limit := cfg.MaxPivotsPerHyp
		if limit > len(actions) {
			limit = len(actions)
		}
		for _, action := range actions[:limit] {
			e.enqueueResearchAction(ctx, a.ID, h.ID, action, in, cfg)
		}
		resumed++
	}
	if resumed > 0 {
		e.event(ctx, a.ID, "", "research.checkpoint_restored", "durable hypotheses restored", map[string]any{"hypotheses": resumed})
	}
}

type sourceCorrelation struct {
	SourcePath string        `json:"source_path"`
	Theme      string        `json:"theme,omitempty"`
	FilesRead  int           `json:"files_read"`
	Matches    []sourceMatch `json:"matches,omitempty"`
	Routes     []string      `json:"routes,omitempty"`
}

type sourceMatch struct {
	File     string   `json:"file"`
	Lines    []int    `json:"lines"`
	Keywords []string `json:"keywords"`
}

func correlateSource(ctx context.Context, sourcePath, target, theme string) (sourceCorrelation, error) {
	result := sourceCorrelation{SourcePath: sourcePath, Theme: theme}
	info, err := os.Stat(sourcePath)
	if err != nil {
		return result, err
	}
	keywords := correlationKeywords(target, theme)
	origin := target
	if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
		u.Path, u.RawQuery, u.Fragment = "", "", ""
		origin = strings.TrimRight(u.String(), "/")
	}
	seenRoute := map[string]bool{}
	visit := func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() || result.FilesRead >= 800 || ctx.Err() != nil {
			return ctx.Err()
		}
		if !sourceLike(path) {
			return nil
		}
		fi, err := d.Info()
		if err != nil || fi.Size() > 2<<20 {
			return nil
		}
		f, err := os.Open(path)
		if err != nil {
			return nil
		}
		defer f.Close()
		result.FilesRead++
		matches := map[string]bool{}
		var lines []int
		s := bufio.NewScanner(f)
		s.Buffer(make([]byte, 4096), 2<<20)
		lineNo := 0
		for s.Scan() {
			lineNo++
			line := s.Text()
			low := strings.ToLower(line)
			for _, keyword := range keywords {
				if keyword != "" && strings.Contains(low, keyword) {
					matches[keyword] = true
					if len(lines) < 8 {
						lines = append(lines, lineNo)
					}
				}
			}
			for _, route := range routeTextRe.FindAllString(line, 20) {
				resolved := strings.TrimRight(origin, "/") + "/" + strings.TrimLeft(route, "/")
				if !seenRoute[resolved] {
					seenRoute[resolved] = true
					result.Routes = append(result.Routes, resolved)
				}
			}
		}
		if len(matches) > 0 {
			keys := make([]string, 0, len(matches))
			for k := range matches {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			rel, _ := filepath.Rel(sourcePath, path)
			result.Matches = append(result.Matches, sourceMatch{File: rel, Lines: lines, Keywords: keys})
		}
		return nil
	}
	if info.IsDir() {
		err = filepath.WalkDir(sourcePath, visit)
	} else {
		err = visit(sourcePath, fileEntry{info}, nil)
	}
	if err != nil && err != context.Canceled && err != context.DeadlineExceeded {
		return result, err
	}
	if len(result.Routes) > 30 {
		result.Routes = result.Routes[:30]
	}
	if len(result.Matches) > 120 {
		result.Matches = result.Matches[:120]
	}
	return result, ctx.Err()
}

type fileEntry struct{ os.FileInfo }

func (f fileEntry) Type() os.FileMode          { return f.Mode().Type() }
func (f fileEntry) Info() (os.FileInfo, error) { return f.FileInfo, nil }

func correlationKeywords(target, theme string) []string {
	keywords := []string{"authorization", "permission", "role", "admin", "user", "auth"}
	if u, err := url.Parse(target); err == nil {
		if h := strings.ToLower(u.Hostname()); h != "" {
			keywords = append(keywords, h)
		}
		for _, p := range strings.Split(strings.ToLower(u.Path), "/") {
			if len(p) >= 4 {
				keywords = append(keywords, p)
			}
		}
	}
	switch theme {
	case "async_ingress":
		keywords = append(keywords, "email", "from", "sender", "dmarc", "dkim", "spf", "ses", "lambda", "queue", "kafka", "webhook", "publish", "submitter")
	case "authorization":
		keywords = append(keywords, "group", "credential", "session", "identity", "owner", "tenant", "endorsement")
	}
	return uniqueStrings(keywords)
}

func sourceLike(path string) bool {
	low := strings.ToLower(path)
	for _, part := range []string{"/node_modules/", "/.git/", "/vendor/", "/dist/", "/build/"} {
		if strings.Contains(low, part) {
			return false
		}
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".go", ".ts", ".tsx", ".js", ".jsx", ".py", ".rb", ".java", ".kt", ".rs", ".php", ".cs", ".sql", ".yaml", ".yml", ".json", ".toml", ".md", ".html", ".xml":
		return true
	default:
		return false
	}
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(strings.ToLower(s)); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func researchDedup(kind, target string) string {
	keyTarget := requestShape(target)
	if kind == "async_ingress" || kind == "trust_boundary" {
		if u, err := url.Parse(target); err == nil && u.Hostname() != "" && !researchSpecificPath(kind, u.Path) {
			u.Path, u.RawPath, u.RawQuery, u.Fragment = "", "", "", ""
			keyTarget = u.String()
		}
	}
	h := sha256.Sum256([]byte(kind + "\x00" + keyTarget))
	return hex.EncodeToString(h[:16])
}

func researchSpecificPath(kind, path string) bool {
	low := strings.ToLower(path)
	markers := []string{"internal", "admin", "auth", "permission", "role"}
	if kind == "async_ingress" {
		markers = []string{"mail", "webhook", "callback", "event", "queue", "incoming", "publish"}
	}
	for _, marker := range markers {
		if strings.Contains(low, marker) {
			return true
		}
	}
	return false
}

func browserConfidence(r BrowserResult) float64 {
	confidence := 0.65
	if r.Status >= 200 && r.Status < 300 {
		confidence += 0.1
	}
	if len(r.ResearchHints) > 0 {
		confidence += 0.1
	}
	if len(r.Forms) > 0 || r.Auth {
		confidence += 0.05
	}
	if len(r.Requests) > 0 || len(r.WebSockets) > 0 {
		confidence += 0.05
	}
	if confidence > 0.95 {
		confidence = 0.95
	}
	return confidence
}
