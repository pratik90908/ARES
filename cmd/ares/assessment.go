package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/pratik90908/ARES/internal/assessment"
	"github.com/pratik90908/ARES/internal/conductor"
	"github.com/pratik90908/ARES/internal/config"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/graph"
	"github.com/pratik90908/ARES/internal/guard"
	"github.com/pratik90908/ARES/internal/hunt"
	"github.com/pratik90908/ARES/internal/identity"
	"github.com/pratik90908/ARES/internal/memory"
	"github.com/pratik90908/ARES/internal/oob"
	"github.com/pratik90908/ARES/internal/rate"
	"github.com/pratik90908/ARES/internal/session"
)

func loadAssessmentEngine() (*assessment.Engine, func(), error) {
	core, closeFn, err := loadEngine()
	if err != nil {
		return nil, closeFn, err
	}
	configPath := activeConfigPath()
	c, err := config.Load(configPath)
	if err != nil {
		closeFn()
		return nil, func() {}, err
	}
	storagePath := activeStoragePath(configPath, c)
	sessions, err := session.NewStore(filepath.Join(storagePath, "sessions"))
	if err != nil {
		closeFn()
		return nil, func() {}, err
	}
	lab := identity.NewLab(core.DB, sessions)
	g := graph.New(core.DB)
	ex := exchange.NewGuarded(core.DB, lab, guard.New(core.Scope, core.Policy, c.Execution.MaxConcurrency))
	h := hunt.New(core.DB, g)
	h.Mem = memory.New(storagePath)
	o := oob.New(core.DB, "")
	if core.Scope.MaxRequestRate > 0 {
		rate.SetGlobal(float64(core.Scope.MaxRequestRate), 2)
	}
	deps := conductor.Deps{Hunt: h, Ex: ex, Lab: lab, DB: core.DB, Mem: h.Mem}
	deps.OOBCallback = func(id string) string {
		t, err := o.Get(context.Background(), id)
		if err != nil {
			return ""
		}
		return t.Callback
	}
	ae := &assessment.Engine{Core: core, DB: core.DB, Graph: g, Deps: deps}
	fallback := assessment.HTTPBrowser{Exchange: ex}
	smart := assessment.NewSmartBrowser(lab, fallback, storagePath, func(target string) bool { return core.Scope.Check(target).Allowed })
	ae.Browser = smart
	return ae, func() {
		_ = smart.Close()
		closeFn()
	}, nil
}

func assessmentCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("assessment requires start|run|resume|status|list|research|steer|cancel|report")
	}
	if args[0] == "start" {
		fresh, stateDir := assessmentStateFlags(args[1:])
		if stateDir != "" {
			if abs, err := filepath.Abs(stateDir); err == nil {
				stateDir = abs
			}
			_ = os.Setenv("ARES_STATE_DIR", stateDir)
			if c, err := config.Load(activeConfigPath()); err == nil {
				_ = rememberActiveStorage(activeConfigPath(), c, stateDir)
			}
		} else if fresh {
			configPath := activeConfigPath()
			if c, err := config.Load(configPath); err == nil {
				base := relativeTo(filepath.Dir(configPath), c.Storage.Directory)
				stateDir = filepath.Join(base, "runs", time.Now().UTC().Format("20060102T150405.000000000Z"))
				_ = os.Setenv("ARES_STATE_DIR", stateDir)
				_ = rememberActiveStorage(configPath, c, stateDir)
			}
		}
	}
	ae, closeFn, err := loadAssessmentEngine()
	if err != nil {
		return err
	}
	defer closeFn()
	switch args[0] {
	case "start":
		fs := flag.NewFlagSet("assessment start", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		target := fs.String("target", "", "root domain or URL")
		notes := fs.String("notes", "", "assessment guidance")
		api := fs.String("api", "", "API specification path")
		har := fs.String("har", "", "HAR path")
		source := fs.String("source", "", "source tree path")
		a := fs.String("identity-a", "", "primary identity")
		b := fs.String("identity-b", "", "secondary identity")
		workers := fs.Int("workers", 4, "parallel workers")
		maxTasks := fs.Int("max-tasks", 300, "maximum durable missions")
		frontier := fs.Int("frontier", 24, "ranked discovery assets admitted to liveness probing")
		navigationFrontier := fs.Int("navigation-frontier", 12, "ranked links admitted from each mapped page")
		packPayloads := fs.Int("pack-payloads", 8, "maximum payload requests per autonomous attack task")
		maxHypotheses := fs.Int("max-hypotheses", 100, "maximum durable research hypotheses")
		maxPivots := fs.Int("max-pivots", 3, "maximum queued pivots per hypothesis")
		stagnation := fs.Int("stagnation-window", 3, "no-signal attempts before budget reallocation")
		discoveryTimeout := fs.Duration("discovery-timeout", 75*time.Second, "passive discovery silence timeout before fallback")
		duration := fs.Duration("duration", 45*time.Minute, "assessment runtime budget")
		heartbeat := fs.Duration("heartbeat", 0, "emit sparse NDJSON progress capsules at this interval")
		detach := fs.Bool("detach", false, "create without running")
		_ = fs.Bool("fresh", false, "use a new isolated persistent state directory")
		_ = fs.String("state-dir", "", "override persistent state directory for this run")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *target == "" {
			return fmt.Errorf("--target required")
		}
		cfg := assessment.DefaultConfig()
		cfg.Workers = *workers
		cfg.MaxTasks = *maxTasks
		cfg.DiscoveryFrontier = *frontier
		cfg.NavigationFrontier = *navigationFrontier
		cfg.PackPayloadBudget = *packPayloads
		cfg.MaxHypotheses = *maxHypotheses
		cfg.MaxPivotsPerHyp = *maxPivots
		cfg.StagnationWindow = *stagnation
		cfg.DiscoveryTimeout = *discoveryTimeout
		cfg.MaxDuration = *duration
		as, err := ae.Start(ctx, *target, assessment.Context{Notes: *notes, APIPath: *api, HARPath: *har, SourcePath: *source, IdentityA: *a, IdentityB: *b}, cfg)
		if err != nil {
			return err
		}
		if *detach {
			return json.NewEncoder(out).Encode(as)
		}
		return runAssessmentWithHeartbeat(ctx, ae, as.ID, *heartbeat, out)
	case "run", "resume":
		if len(args) < 2 {
			return fmt.Errorf("assessment %s requires id", args[0])
		}
		fs := flag.NewFlagSet("assessment "+args[0], flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		heartbeat := fs.Duration("heartbeat", 0, "emit sparse NDJSON progress capsules at this interval")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		return runAssessmentWithHeartbeat(ctx, ae, args[1], *heartbeat, out)
	case "status":
		if len(args) < 2 {
			return fmt.Errorf("assessment status requires id")
		}
		fs := flag.NewFlagSet("assessment status", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		events := fs.Int("events", 8, "maximum recent or delta events (0 for none)")
		after := fs.Int64("after", 0, "return events after this sequence cursor")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		s, err := ae.StatusSince(ctx, args[1], *events, *after)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(s)
	case "list":
		fs := flag.NewFlagSet("assessment list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		verbose := fs.Bool("verbose", false, "include full context and configuration JSON")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		rows, err := ae.DB.ListAssessments(ctx, "", 50)
		if err != nil {
			return err
		}
		if *verbose {
			return json.NewEncoder(out).Encode(rows)
		}
		compact := make([]map[string]any, 0, len(rows))
		for _, a := range rows {
			counts, _ := ae.DB.AssessmentTaskCounts(ctx, a.ID)
			compact = append(compact, map[string]any{"id": a.ID, "target": a.Target, "state": a.Status, "phase": a.Phase, "tasks": counts, "updated_at": a.UpdatedAt})
		}
		return json.NewEncoder(out).Encode(compact)
	case "research":
		if len(args) < 2 {
			return fmt.Errorf("assessment research requires id")
		}
		fs := flag.NewFlagSet("assessment research", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		status := fs.String("status", "", "hypothesis status filter")
		limit := fs.Int("limit", 100, "maximum hypotheses and coverage items")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		hyps, err := ae.DB.ListResearchHypotheses(ctx, args[1], *status, *limit)
		if err != nil {
			return err
		}
		coverage, err := ae.DB.ListAssessmentCoverage(ctx, args[1], "", *limit)
		if err != nil {
			return err
		}
		counts, _ := ae.DB.ResearchHypothesisCounts(ctx, args[1])
		return json.NewEncoder(out).Encode(map[string]any{"assessment_id": args[1], "counts": counts, "hypotheses": hyps, "coverage": coverage})
	case "steer":
		if len(args) < 2 {
			return fmt.Errorf("assessment steer requires id")
		}
		fs := flag.NewFlagSet("assessment steer", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		target := fs.String("target", "", "additional target")
		notes := fs.String("notes", "", "guidance")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		s, err := ae.Steer(ctx, args[1], *target, *notes)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(s)
	case "cancel":
		if len(args) < 2 {
			return fmt.Errorf("assessment cancel requires id")
		}
		if err := ae.Cancel(ctx, args[1]); err != nil {
			return err
		}
		s, _ := ae.Status(ctx, args[1], 20)
		return json.NewEncoder(out).Encode(s)
	case "report":
		if len(args) < 2 {
			return fmt.Errorf("assessment report requires id")
		}
		fs := flag.NewFlagSet("assessment report", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		outputPath := fs.String("out", "", "write markdown to path")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		report, err := ae.MarkdownReport(ctx, args[1])
		if err != nil {
			return err
		}
		if *outputPath == "" {
			_, err = io.WriteString(out, report)
			return err
		}
		if err := os.WriteFile(*outputPath, []byte(report), 0o600); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]string{"assessment_id": args[1], "report": *outputPath})
	default:
		return fmt.Errorf("unknown assessment command")
	}
}

func assessmentStateFlags(args []string) (fresh bool, stateDir string) {
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--fresh":
			fresh = true
		case args[i] == "--state-dir" && i+1 < len(args):
			stateDir = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--state-dir="):
			stateDir = strings.TrimPrefix(args[i], "--state-dir=")
		}
	}
	return fresh, stateDir
}

func runAssessmentWithHeartbeat(ctx context.Context, ae *assessment.Engine, id string, interval time.Duration, out io.Writer) error {
	if interval <= 0 {
		s, err := ae.Run(ctx, id)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(s)
	}
	type result struct {
		status assessment.Status
		err    error
	}
	done := make(chan result, 1)
	go func() {
		s, err := ae.Run(ctx, id)
		done <- result{status: s, err: err}
	}()
	enc := json.NewEncoder(out)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case r := <-done:
			if r.err != nil {
				return r.err
			}
			return enc.Encode(map[string]any{"type": "result", "assessment": r.status})
		case <-ticker.C:
			s, err := ae.Status(ctx, id, 0)
			if err == nil {
				if err := enc.Encode(map[string]any{"type": "heartbeat", "id": s.ID, "state": s.State, "phase": s.Phase, "tasks": s.Tasks, "findings": len(s.Findings), "summary": s.Summary}); err != nil {
					return err
				}
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}
