package engine

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/artifact"
	"github.com/pratik90908/ARES/internal/cache"
	"github.com/pratik90908/ARES/internal/candidate"
	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/operation"
	"github.com/pratik90908/ARES/internal/policy"
	"github.com/pratik90908/ARES/internal/runner"
	"github.com/pratik90908/ARES/internal/scope"
	"github.com/pratik90908/ARES/internal/tool"
)

type Engine struct {
	Scope     scope.Manifest
	Policy    policy.Policy
	Registry  *tool.Registry
	Runner    runner.Runner
	Artifacts *artifact.Store
	DB        *database.DB
	// AutoCandidates promotes high-value observations into finding candidates.
	AutoCandidates bool
}

func (e *Engine) Execute(ctx context.Context, req operation.Request) (operation.Capsule, error) {
	def, err := operation.Get(req.Operation)
	if err != nil {
		return failed("invalid_input", err), err
	}
	if req.Profile == "" {
		req.Profile = "passive"
	}
	if req.MaxItems == 0 {
		req.MaxItems = 100
	}
	maxItems := 1000
	if req.Operation == "surface.discover" {
		maxItems = 10000
	}
	if req.MaxItems < 1 || req.MaxItems > maxItems {
		err = fmt.Errorf("max_items must be between 1 and %d", maxItems)
		return failed("invalid_input", err), err
	}
	if req.Params == nil {
		req.Params = map[string]string{}
	}
	// Auth context may also arrive via params.
	if req.AuthContextID == "" {
		req.AuthContextID = req.Params["session_id"]
		if req.AuthContextID == "" {
			req.AuthContextID = req.Params["session_a"]
		}
	}
	sd := e.Scope.Check(req.Target)
	if !sd.Allowed {
		err = fmt.Errorf("scope rejected target: %s", sd.Reason)
		return failed("scope_rejection", err), err
	}
	adapter, health, err := e.Registry.Resolve(ctx, def.Capability)
	if err != nil {
		return failed("unavailable_dependency", err), err
	}
	pd := e.Policy.Check(def.ID, adapter.Name(), adapter.Risk(), req.Approved)
	if !pd.Allowed {
		class := "policy_rejection"
		if pd.ApprovalRequired {
			class = "approval_required"
		}
		err = fmt.Errorf("policy rejected execution: %s", pd.Reason)
		return failed(class, err), err
	}

	var plan tool.Plan
	parametric, isParametric := adapter.(tool.ParametricExecutor)
	if isParametric {
		plan, err = parametric.BuildParams(sd.Canonical, req.Profile, req.Params)
	} else {
		plan, err = adapter.Build(sd.Canonical, req.Profile)
	}
	if err != nil {
		return failed("invalid_configuration", err), err
	}
	if plan.Timeout == 0 || plan.Timeout > def.DefaultTimeout {
		plan.Timeout = def.DefaultTimeout
	}

	scopeHash, _ := cache.Hash(e.Scope)
	policyHash, _ := cache.Hash(e.Policy)
	// Redact secret-like params before hashing into cache key.
	ph, _ := cache.ParamsHash(redactParams(req.Params))
	key, _ := cache.Key(cache.Input{
		Operation: def.ID, Target: sd.Canonical, Profile: req.Profile,
		AdapterVersion: adapter.Version(), ToolVersion: health.Version,
		ScopeHash: scopeHash, PolicyHash: policyHash,
		AuthContextID: req.AuthContextID, ParamsHash: ph,
	})
	// Skip cache for mutating request ops with bodies or non-GET by default when params present — still cache by full key.
	if cached, ok, cacheErr := e.DB.FindCache(ctx, key, time.Now().Add(-def.CacheLifetime)); cacheErr == nil && ok {
		handles := make([]string, 0, len(cached.EvidenceIDs))
		for _, id := range cached.EvidenceIDs {
			handles = append(handles, "ares://evidence/"+id)
		}
		return operation.Capsule{RunID: cached.ID, Status: "completed", Summary: cached.Summary, Artifacts: handles, Cached: true, SuggestedNextOperations: operation.SuggestedNextFor(def.ID, cached.Summary, nil)}, nil
	}
	// This second check is deliberately adjacent to launch.
	if final := e.Scope.Check(sd.Canonical); !final.Allowed {
		err = fmt.Errorf("scope rejected target immediately before execution: %s", final.Reason)
		return failed("scope_rejection", err), err
	}
	if final := e.Policy.Check(def.ID, adapter.Name(), adapter.Risk(), req.Approved); !final.Allowed {
		err = fmt.Errorf("policy rejected execution immediately before execution: %s", final.Reason)
		return failed("policy_rejection", err), err
	}
	runID := newID("run")
	argsJSON, _ := json.Marshal(plan.SanitizedArgs)
	// Sanitize request for persistence (strip Authorization-like param values).
	persistReq := req
	persistReq.Params = redactParams(req.Params)
	inputsJSON, _ := json.Marshal(persistReq)
	fpSum := sha256.Sum256([]byte(plan.Binary + "\x00" + strings.Join(plan.SanitizedArgs, "\x00")))
	runnerName := e.Runner.Name()
	if _, ok := adapter.(tool.NativeExecutor); ok || isParametric {
		runnerName = "native"
	}
	start := database.RunStart{ID: runID, Operation: def.ID, Target: sd.Canonical, Tool: adapter.Name(), ToolVersion: health.Version, AdapterVersion: adapter.Version(), Runner: runnerName, Fingerprint: hex.EncodeToString(fpSum[:]), Inputs: string(inputsJSON), Args: string(argsJSON), ScopeDecision: sd.Reason, CacheKey: key, StartedAt: time.Now().UTC()}
	if err = e.DB.StartRun(ctx, start); err != nil {
		return failed("persistence_failure", err), err
	}
	var rr runner.Result
	if isParametric {
		execCtx := ctx
		var cancel context.CancelFunc
		if plan.Timeout > 0 {
			execCtx, cancel = context.WithTimeout(ctx, plan.Timeout)
			defer cancel()
		}
		rr.StartedAt = time.Now().UTC()
		stdoutBytes, execErr := parametric.ExecuteParams(execCtx, sd.Canonical, req.Profile, req.Params)
		rr.EndedAt = time.Now().UTC()
		rr.Stdout = stdoutBytes
		rr.Err = execErr
		if execErr != nil {
			rr.ExitCode = 1
			if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
				rr.TimedOut = true
			}
		} else {
			rr.ExitCode = 0
		}
	} else if native, ok := adapter.(tool.NativeExecutor); ok {
		execCtx := ctx
		var cancel context.CancelFunc
		if plan.Timeout > 0 {
			execCtx, cancel = context.WithTimeout(ctx, plan.Timeout)
			defer cancel()
		}
		rr.StartedAt = time.Now().UTC()
		stdoutBytes, execErr := native.Execute(execCtx, sd.Canonical, req.Profile)
		rr.EndedAt = time.Now().UTC()
		rr.Stdout = stdoutBytes
		rr.Err = execErr
		if execErr != nil {
			rr.ExitCode = 1
			if errors.Is(execCtx.Err(), context.DeadlineExceeded) {
				rr.TimedOut = true
			}
		} else {
			rr.ExitCode = 0
		}
	} else {
		rr = e.Runner.Run(ctx, runner.Request{Binary: plan.Binary, Args: plan.Args, Timeout: plan.Timeout})
	}
	stdout, storeErr := e.Artifacts.Put(rr.Stdout)
	if storeErr != nil {
		return e.finishFailure(ctx, runID, rr, "evidence_failure", storeErr)
	}
	stderr, storeErr := e.Artifacts.Put(rr.Stderr)
	if storeErr != nil {
		return e.finishFailure(ctx, runID, rr, "evidence_failure", storeErr)
	}
	stdoutID := newID("ev")
	stderrID := newID("ev")
	for _, ev := range []model.Evidence{{ID: stdoutID, Type: "tool_stdout", MIMEType: "application/x-ndjson", Hash: stdout.Hash, Size: stdout.Size, Path: stdout.Path, CreatedAt: rr.EndedAt, SourceRun: runID, RedactionStatus: "original"}, {ID: stderrID, Type: "tool_stderr", MIMEType: "text/plain", Hash: stderr.Hash, Size: stderr.Size, Path: stderr.Path, CreatedAt: rr.EndedAt, SourceRun: runID, RedactionStatus: "original"}} {
		if err = e.DB.AddEvidence(ctx, ev); err != nil {
			return e.finishFailure(ctx, runID, rr, "persistence_failure", err)
		}
	}
	if rr.Err != nil {
		class := "execution_failure"
		if rr.TimedOut {
			class = "timeout"
		} else if errors.Is(rr.Err, context.Canceled) {
			class = "cancelled"
		}
		return e.finishFailure(ctx, runID, rr, class, rr.Err)
	}
	parsed, err := adapter.Parse(rr.Stdout)
	if err != nil {
		return e.finishFailure(ctx, runID, rr, "parse_failure", err)
	}
	// Discovered assets are untrusted adapter output and are revalidated before persistence or downstream use.
	accepted := parsed.Assets[:0]
	rejected := 0
	for _, a := range parsed.Assets {
		if e.Scope.Check(a.Value).Allowed {
			accepted = append(accepted, a)
		} else {
			rejected++
		}
	}
	parsed.Assets = accepted
	parsed.Summary["rejected_out_of_scope"] = rejected
	if err = e.DB.UpsertAssets(ctx, parsed.Assets); err != nil {
		return e.finishFailure(ctx, runID, rr, "persistence_failure", err)
	}
	if err = e.DB.SaveRunSummary(ctx, runID, parsed.Summary); err != nil {
		return e.finishFailure(ctx, runID, rr, "persistence_failure", err)
	}
	if err = e.DB.FinishRun(ctx, runID, "completed", "", "", rr.ExitCode, rr.EndedAt); err != nil {
		return failed("persistence_failure", err), err
	}
	truncated := len(parsed.Assets) > req.MaxItems || len(parsed.Highlights) > req.MaxItems
	highlights := parsed.Highlights
	if len(highlights) > req.MaxItems {
		highlights = highlights[:req.MaxItems]
	}
	// Assets are first-class observations so autonomous consumers can fan out
	// without reopening raw evidence or querying global engagement state.
	observations := make([]operation.Observation, 0, len(parsed.Assets)+len(highlights))
	for _, a := range parsed.Assets {
		if len(observations) >= req.MaxItems {
			break
		}
		observations = append(observations, operation.Observation{Type: a.Type, Asset: a.Value, Confidence: 1})
	}
	for _, h := range highlights {
		if len(observations) >= req.MaxItems {
			break
		}
		observations = append(observations, operation.Observation{Type: h.Type, Asset: h.Asset, Confidence: h.Confidence})
	}
	cap := operation.Capsule{
		RunID: runID, Status: "completed", Summary: parsed.Summary,
		HighValueObservations:   observations,
		Artifacts:               []string{"ares://evidence/" + stdoutID, "ares://evidence/" + stderrID, "ares://run/" + runID},
		SuggestedNextOperations: operation.SuggestedNextFor(def.ID, parsed.Summary, observations),
		Truncated:               truncated,
	}
	if e.AutoCandidates {
		scores := candidate.FromCapsule(def.ID, sd.Canonical, cap)
		for _, s := range scores {
			if existing, ok, err := e.DB.FindFindingByDedup(ctx, s.DedupKey); err == nil && ok {
				cap.Candidates = append(cap.Candidates, existing.ID)
				continue
			}
			f := candidate.ToFinding(s, []string{stdoutID})
			if err := e.DB.UpsertFinding(ctx, f); err == nil {
				cap.Candidates = append(cap.Candidates, f.ID)
			}
		}
		if len(cap.Candidates) > 0 {
			cap.Summary["candidates_created"] = len(cap.Candidates)
		}
	}
	return cap, nil
}
func (e *Engine) finishFailure(ctx context.Context, id string, rr runner.Result, class string, cause error) (operation.Capsule, error) {
	_ = e.DB.FinishRun(ctx, id, "failed", class, redact(cause.Error()), rr.ExitCode, time.Now().UTC())
	c := failed(class, cause)
	c.RunID = id
	return c, cause
}
func failed(class string, err error) operation.Capsule {
	return operation.Capsule{Status: "failed", Summary: map[string]int{}, Artifacts: []string{}, Error: &operation.CompactError{Class: class, Message: redact(err.Error())}}
}
func newID(prefix string) string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + "_" + hex.EncodeToString(b)
}
func redact(s string) string {
	for _, marker := range []string{"token=", "apikey=", "api_key=", "authorization:", "bearer "} {
		if i := strings.Index(strings.ToLower(s), marker); i >= 0 {
			end := strings.IndexAny(s[i+len(marker):], " &\n\r\t\"'")
			if end < 0 {
				end = len(s) - i - len(marker)
			}
			s = s[:i+len(marker)] + "[REDACTED]" + s[i+len(marker)+end:]
		}
	}
	return s
}

func redactParams(in map[string]string) map[string]string {
	if len(in) == 0 {
		return nil
	}
	out := map[string]string{}
	for k, v := range in {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "body") || strings.Contains(lk, "header") || strings.Contains(lk, "auth") || strings.Contains(lk, "cookie") || strings.Contains(lk, "token") {
			if len(v) > 0 {
				out[k] = "[REDACTED]"
				continue
			}
		}
		// Redact Authorization values inside headers JSON/text.
		if strings.Contains(strings.ToLower(v), "authorization") || strings.Contains(strings.ToLower(v), "bearer ") {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = v
	}
	return out
}
