package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/assessment"
	"github.com/pratik90908/ARES/internal/engine"
	"github.com/pratik90908/ARES/internal/operation"
)

// Server is a token-efficient MCP surface for AI agents.
// Prefer hunt/pack/graph tools over dumping every low-level operation.
type Server struct {
	Engine     *engine.Engine
	Assessment *assessment.Engine
	In         io.Reader
	Out, Log   io.Writer
	// ARESBin is the path to the ares binary for pack/hunt CLI bridge (optional).
	ARESBin string
	// Env for CLI bridge (ARES_CONFIG etc).
	Env []string
}
type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}
type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func (s *Server) Serve(ctx context.Context) error {
	scan := bufio.NewScanner(s.In)
	scan.Buffer(make([]byte, 4096), 1024*1024)
	enc := json.NewEncoder(s.Out)
	for scan.Scan() {
		var req request
		if err := json.Unmarshal(scan.Bytes(), &req); err != nil {
			_ = enc.Encode(response{JSONRPC: "2.0", Error: &rpcError{Code: -32700, Message: "parse error"}})
			continue
		}
		if len(req.ID) == 0 {
			continue
		}
		res := s.handle(ctx, req)
		if err := enc.Encode(res); err != nil {
			return fmt.Errorf("write MCP response: %w", err)
		}
	}
	return scan.Err()
}

func (s *Server) handle(ctx context.Context, r request) response {
	base := response{JSONRPC: "2.0", ID: r.ID}
	switch r.Method {
	case "initialize":
		base.Result = map[string]any{
			"protocolVersion": "2025-03-26",
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]string{"name": "ares", "version": "0.9.0-autonomy"},
		}
	case "ping":
		base.Result = map[string]any{}
	case "tools/list":
		base.Result = map[string]any{"tools": compactTools()}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(r.Params, &p); err != nil {
			return rpcFailure(base, -32602, "invalid params", nil)
		}
		switch p.Name {
		case "ares.run":
			var in operation.Request
			if err := json.Unmarshal(p.Arguments, &in); err != nil {
				return rpcFailure(base, -32602, "invalid operation input", nil)
			}
			if in.Operation == "" {
				return rpcFailure(base, -32602, "operation required", nil)
			}
			capsule, err := s.Engine.Execute(ctx, in)
			if len(capsule.HighValueObservations) > 8 {
				capsule.HighValueObservations = capsule.HighValueObservations[:8]
				capsule.Truncated = true
			}
			base.Result = map[string]any{"content": []any{map[string]string{"type": "text", "text": mustJSON(capsule)}}, "structuredContent": capsule, "isError": err != nil}
			return base
		case "ares.assessment.start":
			if s.Assessment == nil {
				return rpcFailure(base, -32603, "assessment runtime unavailable", nil)
			}
			var in struct {
				Target             string `json:"target"`
				Notes              string `json:"notes"`
				APIPath            string `json:"api_path"`
				HARPath            string `json:"har_path"`
				SourcePath         string `json:"source_path"`
				IdentityA          string `json:"identity_a"`
				IdentityB          string `json:"identity_b"`
				Workers            int    `json:"workers"`
				MaxTasks           int    `json:"max_tasks"`
				DiscoveryFrontier  int    `json:"discovery_frontier"`
				NavigationFrontier int    `json:"navigation_frontier"`
				PackPayloads       int    `json:"pack_payloads"`
				MaxHypotheses      int    `json:"max_hypotheses"`
				MaxPivots          int    `json:"max_pivots"`
				Stagnation         int    `json:"stagnation_window"`
				DiscoverySeconds   int    `json:"discovery_timeout_seconds"`
				DurationSeconds    int    `json:"duration_seconds"`
				Detach             bool   `json:"detach"`
			}
			if err := json.Unmarshal(p.Arguments, &in); err != nil || in.Target == "" {
				return rpcFailure(base, -32602, "target required", nil)
			}
			cfg := assessment.DefaultConfig()
			if in.Workers > 0 {
				cfg.Workers = in.Workers
			}
			if in.MaxTasks > 0 {
				cfg.MaxTasks = in.MaxTasks
			}
			if in.DiscoveryFrontier > 0 {
				cfg.DiscoveryFrontier = in.DiscoveryFrontier
			}
			if in.NavigationFrontier > 0 {
				cfg.NavigationFrontier = in.NavigationFrontier
			}
			if in.PackPayloads > 0 {
				cfg.PackPayloadBudget = in.PackPayloads
			}
			if in.MaxHypotheses > 0 {
				cfg.MaxHypotheses = in.MaxHypotheses
			}
			if in.MaxPivots > 0 {
				cfg.MaxPivotsPerHyp = in.MaxPivots
			}
			if in.Stagnation > 0 {
				cfg.StagnationWindow = in.Stagnation
			}
			if in.DiscoverySeconds > 0 {
				cfg.DiscoveryTimeout = time.Duration(in.DiscoverySeconds) * time.Second
			}
			if in.DurationSeconds > 0 {
				cfg.MaxDuration = time.Duration(in.DurationSeconds) * time.Second
			}
			a, err := s.Assessment.Start(ctx, in.Target, assessment.Context{Notes: in.Notes, APIPath: in.APIPath, HARPath: in.HARPath, SourcePath: in.SourcePath, IdentityA: in.IdentityA, IdentityB: in.IdentityB}, cfg)
			if err != nil {
				return assessmentResult(base, map[string]any{"error": err.Error()}, true)
			}
			if in.Detach {
				return assessmentResult(base, a, false)
			}
			st, err := s.Assessment.Run(ctx, a.ID)
			return assessmentResult(base, st, err != nil)
		case "ares.assessment.status", "ares.assessment.research", "ares.assessment.run", "ares.assessment.cancel", "ares.assessment.steer", "ares.assessment.report":
			if s.Assessment == nil {
				return rpcFailure(base, -32603, "assessment runtime unavailable", nil)
			}
			var in struct {
				ID     string `json:"id"`
				Target string `json:"target"`
				Notes  string `json:"notes"`
				After  int64  `json:"after_event_seq"`
				Events int    `json:"events"`
			}
			if err := json.Unmarshal(p.Arguments, &in); err != nil || in.ID == "" {
				return rpcFailure(base, -32602, "id required", nil)
			}
			var value any
			var callErr error
			switch p.Name {
			case "ares.assessment.status":
				if in.Events <= 0 {
					in.Events = 8
				}
				value, callErr = s.Assessment.StatusSince(ctx, in.ID, in.Events, in.After)
			case "ares.assessment.research":
				hyps, err := s.Assessment.DB.ListResearchHypotheses(ctx, in.ID, "", 100)
				if err == nil {
					coverage, coverageErr := s.Assessment.DB.ListAssessmentCoverage(ctx, in.ID, "", 200)
					callErr = coverageErr
					value = map[string]any{"hypotheses": hyps, "coverage": coverage}
				} else {
					callErr = err
				}
			case "ares.assessment.run":
				value, callErr = s.Assessment.Run(ctx, in.ID)
			case "ares.assessment.cancel":
				callErr = s.Assessment.Cancel(ctx, in.ID)
				value, _ = s.Assessment.Status(ctx, in.ID, 20)
			case "ares.assessment.steer":
				value, callErr = s.Assessment.Steer(ctx, in.ID, in.Target, in.Notes)
			case "ares.assessment.report":
				value, callErr = s.Assessment.MarkdownReport(ctx, in.ID)
			}
			if callErr != nil {
				return assessmentResult(base, map[string]any{"error": callErr.Error()}, true)
			}
			return assessmentResult(base, value, false)
		case "ares.pack", "ares.hunt", "ares.payload", "ares.finding", "ares.memory":
			out, err := s.cliBridge(ctx, p.Name, p.Arguments)
			base.Result = map[string]any{
				"content": []any{map[string]string{"type": "text", "text": out}},
				"isError": err != nil,
			}
			if err != nil {
				base.Result.(map[string]any)["content"] = []any{map[string]string{"type": "text", "text": err.Error() + "\n" + out}}
			}
			return base
		default:
			var in operation.Request
			if err := json.Unmarshal(p.Arguments, &in); err != nil {
				return rpcFailure(base, -32602, "invalid operation input", nil)
			}
			in.Operation = p.Name
			capsule, err := s.Engine.Execute(ctx, in)
			if len(capsule.HighValueObservations) > 8 {
				capsule.HighValueObservations = capsule.HighValueObservations[:8]
				capsule.Truncated = true
			}
			base.Result = map[string]any{"content": []any{map[string]string{"type": "text", "text": mustJSON(capsule)}}, "structuredContent": capsule, "isError": err != nil}
			return base
		}
	case "resources/list":
		base.Result = map[string]any{"resources": []any{
			map[string]string{"uri": "ares://ops", "name": "Operations", "mimeType": "application/json"},
			map[string]string{"uri": "ares://packs", "name": "Attack packs", "mimeType": "application/json"},
			map[string]string{"uri": "ares://hunt", "name": "Hunt agenda", "mimeType": "text/plain"},
		}}
	default:
		return rpcFailure(base, -32601, "method not found", nil)
	}
	return base
}

// cliBridge maps MCP tools to the ARES CLI surface without re-implementing it.
func (s *Server) cliBridge(ctx context.Context, name string, argsJSON json.RawMessage) (string, error) {
	bin := s.ARESBin
	if bin == "" {
		bin = "ares"
	}
	var args map[string]any
	_ = json.Unmarshal(argsJSON, &args)
	if args == nil {
		args = map[string]any{}
	}
	var cli []string
	switch name {
	case "ares.pack":
		// {action: list|run, name, target, ...}
		action, _ := args["action"].(string)
		if action == "" {
			action = "list"
		}
		if action == "list" {
			cli = []string{"pack", "list"}
		} else {
			packName, _ := args["name"].(string)
			if packName == "" {
				return "", fmt.Errorf("pack name required")
			}
			cli = []string{"pack", "run", packName}
			cli = append(cli, flagArgs(args, []string{"target", "method", "body", "param", "where", "stage", "waf", "identity", "identity-a", "identity-b", "object", "token", "oob", "oob-id", "max-payloads"})...)
			if v, ok := args["allow_time"].(bool); ok && v {
				cli = append(cli, "--allow-time")
			}
			if v, ok := args["allow_escalate"].(bool); ok && v {
				cli = append(cli, "--allow-escalate")
			}
		}
	case "ares.hunt":
		action, _ := args["action"].(string)
		if action == "" {
			action = "next"
		}
		switch action {
		case "next":
			cli = []string{"hunt", "next"}
		case "list":
			cli = []string{"hunt", "list"}
		case "seed":
			cli = []string{"hunt", "seed"}
			if from, _ := args["from"].(string); from != "" {
				cli = append(cli, "--from", from)
			}
			cli = append(cli, flagArgs(args, []string{"target", "family", "identity-a", "identity-b", "limit"})...)
		case "done":
			id, _ := args["id"].(string)
			cli = []string{"hunt", "done", id}
		default:
			cli = []string{"hunt", action}
		}
	case "ares.payload":
		action, _ := args["action"].(string)
		if action == "" {
			action = "list"
		}
		cli = []string{"payload", action}
		cli = append(cli, flagArgs(args, []string{"family", "tier", "id", "transform", "target", "body"})...)
	case "ares.finding":
		action, _ := args["action"].(string)
		if action == "" {
			action = "list"
		}
		cli = []string{"finding", action}
		if id, _ := args["id"].(string); id != "" && action != "list" {
			cli = append(cli, id)
		}
		cli = append(cli, flagArgs(args, []string{"status", "limit", "out"})...)
	case "ares.memory":
		action, _ := args["action"].(string)
		if action == "" {
			action = "list"
		}
		cli = []string{"memory", action}
		cli = append(cli, flagArgs(args, []string{"kind", "key", "value", "asset", "limit"})...)
	default:
		return "", fmt.Errorf("unknown bridge tool")
	}
	cmd := exec.CommandContext(ctx, bin, cli...)
	if len(s.Env) > 0 {
		cmd.Env = s.Env
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func flagArgs(args map[string]any, keys []string) []string {
	var out []string
	for _, k := range keys {
		// accept both kebab and snake
		v, ok := args[k]
		if !ok {
			snake := strings.ReplaceAll(k, "-", "_")
			v, ok = args[snake]
		}
		if !ok || v == nil {
			continue
		}
		switch t := v.(type) {
		case string:
			if t != "" {
				out = append(out, "--"+k, t)
			}
		case float64:
			out = append(out, "--"+k, fmt.Sprintf("%v", int(t)))
		case bool:
			if t {
				out = append(out, "--"+k)
			}
		}
	}
	return out
}

func compactTools() []any {
	runSchema := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"required":             []string{"operation", "target"},
		"properties": map[string]any{
			"operation":       map[string]string{"type": "string", "description": "semantic op id e.g. surface.discover, http.compare"},
			"target":          map[string]string{"type": "string"},
			"profile":         map[string]string{"type": "string"},
			"auth_context_id": map[string]string{"type": "string"},
			"params":          map[string]any{"type": "object", "additionalProperties": map[string]string{"type": "string"}},
			"max_items":       map[string]string{"type": "integer"},
		},
	}
	packSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"action":     map[string]string{"type": "string", "description": "list|run"},
			"name":       map[string]string{"type": "string", "description": "pack name e.g. inject.sqli"},
			"target":     map[string]string{"type": "string"},
			"param":      map[string]string{"type": "string"},
			"where":      map[string]string{"type": "string"},
			"stage":      map[string]string{"type": "string"},
			"waf":        map[string]string{"type": "string"},
			"identity_a": map[string]string{"type": "string"},
			"identity_b": map[string]string{"type": "string"},
			"token":      map[string]string{"type": "string"},
			"allow_time": map[string]string{"type": "boolean"},
		},
	}
	huntSchema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"action": map[string]string{"type": "string", "description": "next|list|seed|done"},
			"from":   map[string]string{"type": "string", "description": "graph|inject"},
			"target": map[string]string{"type": "string"},
			"family": map[string]string{"type": "string"},
			"id":     map[string]string{"type": "string"},
		},
	}
	tools := []any{
		map[string]any{
			"name": "ares.assessment.start", "description": "Start and autonomously run learn, map, coordinate, attack, and independent proof. Set detach=true to create only.",
			"inputSchema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"target"}, "properties": map[string]any{
				"target": map[string]string{"type": "string"}, "notes": map[string]string{"type": "string"},
				"api_path": map[string]string{"type": "string"}, "har_path": map[string]string{"type": "string"}, "source_path": map[string]string{"type": "string"},
				"identity_a": map[string]string{"type": "string"}, "identity_b": map[string]string{"type": "string"},
				"workers": map[string]string{"type": "integer"}, "max_tasks": map[string]string{"type": "integer"}, "discovery_frontier": map[string]string{"type": "integer"}, "duration_seconds": map[string]string{"type": "integer"}, "detach": map[string]string{"type": "boolean"},
				"max_hypotheses": map[string]string{"type": "integer"}, "max_pivots": map[string]string{"type": "integer"}, "stagnation_window": map[string]string{"type": "integer"}, "discovery_timeout_seconds": map[string]string{"type": "integer"},
			}},
		},
		map[string]any{"name": "ares.assessment.status", "description": "Read compact durable coverage, findings, blockers, and recent or cursor-based event deltas.", "inputSchema": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"id"}, "properties": map[string]any{"id": map[string]string{"type": "string"}, "after_event_seq": map[string]string{"type": "integer"}, "events": map[string]string{"type": "integer"}}}},
		map[string]any{"name": "ares.assessment.research", "description": "Inspect ranked attack hypotheses, proof plans, negative coverage, and queued pivots.", "inputSchema": assessmentIDSchema()},
		map[string]any{"name": "ares.assessment.run", "description": "Run or resume a durable assessment until queue closure.", "inputSchema": assessmentIDSchema()},
		map[string]any{"name": "ares.assessment.steer", "description": "Add an in-scope target or guidance to an assessment.", "inputSchema": map[string]any{"type": "object", "required": []string{"id"}, "properties": map[string]any{"id": map[string]string{"type": "string"}, "target": map[string]string{"type": "string"}, "notes": map[string]string{"type": "string"}}}},
		map[string]any{"name": "ares.assessment.cancel", "description": "Cancel an autonomous assessment.", "inputSchema": assessmentIDSchema()},
		map[string]any{"name": "ares.assessment.report", "description": "Generate a self-contained Markdown assessment report from durable tasks and findings.", "inputSchema": assessmentIDSchema()},
		map[string]any{"name": "ares.run", "description": "Execute semantic recon/HTTP ops. Compact capsules only.", "inputSchema": runSchema},
		map[string]any{"name": "ares.pack", "description": "List or run attack packs (inject.*, authz.*, auth.*). Returns compact verdict JSON.", "inputSchema": packSchema},
		map[string]any{"name": "ares.hunt", "description": "Hunt agenda: next experiment, seed inject/graph, complete.", "inputSchema": huntSchema},
		map[string]any{"name": "ares.payload", "description": "List/render payloads and detect params (token-cheap ids).", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"action": map[string]string{"type": "string"}, "family": map[string]string{"type": "string"}, "target": map[string]string{"type": "string"}}}},
		map[string]any{"name": "ares.finding", "description": "List/show findings.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"action": map[string]string{"type": "string"}, "id": map[string]string{"type": "string"}, "status": map[string]string{"type": "string"}}}},
		map[string]any{"name": "ares.memory", "description": "Engagement memory facts (WAF, tech, notes) for resume.", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{"action": map[string]string{"type": "string"}, "kind": map[string]string{"type": "string"}, "key": map[string]string{"type": "string"}, "value": map[string]string{"type": "string"}}}},
	}
	for _, id := range []string{"surface.discover", "js.analyze", "http.request", "http.compare", "web.crawl"} {
		if d, err := operation.Get(id); err == nil {
			tools = append(tools, map[string]any{
				"name": d.ID, "description": d.Description,
				"inputSchema": map[string]any{
					"type": "object", "required": []string{"target"},
					"properties": map[string]any{
						"target":  map[string]string{"type": "string"},
						"profile": map[string]string{"type": "string"},
						"params":  map[string]any{"type": "object", "additionalProperties": map[string]string{"type": "string"}},
					},
				},
			})
		}
	}
	return tools
}

func assessmentIDSchema() map[string]any {
	return map[string]any{"type": "object", "additionalProperties": false, "required": []string{"id"}, "properties": map[string]any{"id": map[string]string{"type": "string"}}}
}

func assessmentResult(base response, value any, isErr bool) response {
	base.Result = map[string]any{"content": []any{map[string]string{"type": "text", "text": mustJSON(value)}}, "structuredContent": value, "isError": isErr}
	return base
}

func rpcFailure(r response, code int, message string, data any) response {
	r.Error = &rpcError{Code: code, Message: message, Data: data}
	return r
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
