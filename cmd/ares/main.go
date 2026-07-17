package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/pratik90908/ARES/adapters/crawl"
	"github.com/pratik90908/ARES/adapters/dns"
	"github.com/pratik90908/ARES/adapters/httpreq"
	"github.com/pratik90908/ARES/adapters/httpx"
	"github.com/pratik90908/ARES/adapters/jsanalyze"
	"github.com/pratik90908/ARES/adapters/subfinder"
	"github.com/pratik90908/ARES/adapters/tech"
	"github.com/pratik90908/ARES/internal/agent/mcp"
	"github.com/pratik90908/ARES/internal/artifact"
	"github.com/pratik90908/ARES/internal/assessment"
	"github.com/pratik90908/ARES/internal/buildinfo"
	"github.com/pratik90908/ARES/internal/candidate"
	"github.com/pratik90908/ARES/internal/conductor"
	"github.com/pratik90908/ARES/internal/config"
	"github.com/pratik90908/ARES/internal/database"
	"github.com/pratik90908/ARES/internal/engine"
	"github.com/pratik90908/ARES/internal/memory"
	"github.com/pratik90908/ARES/internal/model"
	"github.com/pratik90908/ARES/internal/operation"
	platformpkg "github.com/pratik90908/ARES/internal/platform"
	"github.com/pratik90908/ARES/internal/policy"
	"github.com/pratik90908/ARES/internal/rank"
	reportpkg "github.com/pratik90908/ARES/internal/report"
	"github.com/pratik90908/ARES/internal/runner/local"
	"github.com/pratik90908/ARES/internal/scope"
	"github.com/pratik90908/ARES/internal/session"
	"github.com/pratik90908/ARES/internal/tool"
	"github.com/pratik90908/ARES/internal/validate"
	"github.com/pratik90908/ARES/internal/workflow"
)

var version = buildinfo.Version

const aresBanner = `
    ___    ____  ____________
   /   |  / __ \/ ____/ ___/
  / /| | / /_/ / __/  \__ \
 / ___ |/ _, _/ /___ ___/ /
/_/  |_/_/ |_/_____//____/

  AUTONOMOUS BUG BOUNTY HUNTER
  Map the surface. Test the path. Package the proof.
`

func main() {
	if err := run(context.Background(), os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "ares:", err)
		os.Exit(exitCode(err))
	}
}
func run(ctx context.Context, args []string, out, errOut io.Writer) error {
	if len(args) == 0 {
		fmt.Fprint(out, aresBanner)
		return usage(out)
	}
	switch args[0] {
	case "init":
		return initProject(out)
	case "engage":
		return engageCommand(args[1:], out)
	case "version":
		fmt.Fprintln(out, "ares", version)
		return nil
	case "doctor":
		return doctor(ctx, args[1:], out)
	case "scope":
		return scopeCommand(args[1:], out)
	case "operation":
		return operationCommand(args[1:], out)
	case "tool":
		return toolCommand(ctx, args[1:], out)
	case "asset":
		return assetCommand(ctx, args[1:], out)
	case "finding":
		return findingCommand(ctx, args[1:], out)
	case "evidence":
		return evidenceCommand(ctx, args[1:], out)
	case "session":
		return sessionCommand(ctx, args[1:], out)
	case "status":
		return statusCommand(ctx, out)
	case "assessment", "assess":
		return assessmentCommand(ctx, args[1:], out)
	case "benchmark":
		return benchmarkCommand(ctx, args[1:], out)
	case "identity":
		return identityCommand(ctx, args[1:], out)
	case "graph":
		return graphCommand(ctx, args[1:], out)
	case "exchange":
		return exchangeCommand(ctx, args[1:], out)
	case "hunt":
		return huntCommand(ctx, args[1:], out)
	case "live":
		return liveCommand(ctx, args[1:], out)
	case "pack":
		return packCommand(ctx, args[1:], out)
	case "payload":
		return payloadCommand(args[1:], out)
	case "memory":
		return memoryCommand(args[1:], out)
	case "har":
		return harCommand(args[1:], out)
	case "oob":
		return oobCommand(ctx, args[1:], out)
	case "workflow":
		return workflowCommand(ctx, args[1:], out)
	case "run":
		return runOperation(ctx, args[1:], out)
	case "serve":
		if len(args) > 1 && args[1] == "--mcp" {
			ae, closeFn, err := loadAssessmentEngine()
			if err != nil {
				return err
			}
			defer closeFn()
			return (&mcp.Server{Engine: ae.Core, Assessment: ae, In: os.Stdin, Out: out, Log: errOut}).Serve(ctx)
		}
		return fmt.Errorf("serve requires --mcp")
	default:
		return usage(out)
	}
}
func usage(w io.Writer) error {
	fmt.Fprintln(w, "ARES — cross-platform autonomous bug bounty hunter.\n\nUsage: ares <engage|assessment|init|doctor|status|scope|tool|operation|run|workflow|session|identity|graph|exchange|hunt|live|pack|payload|memory|har|oob|asset|finding|evidence|serve|version>\n\nBootstrap: ares engage init --name PROGRAM --target URL\nAssessment: ares assessment start --target URL\nFocused loop: ares status → ares hunt auto → ares finding retest <id>")
	return nil
}

// statusCommand is the single agent-facing dashboard.
func statusCommand(ctx context.Context, out io.Writer) error {
	lab, _, _, h, _, closeFn, err := loadHuntRuntime()
	if err != nil {
		return err
	}
	defer closeFn()
	eng, close2, err := loadEngine()
	if err != nil {
		return err
	}
	defer close2()
	mem := h.Mem
	if mem == nil {
		cfgPath := activeConfigPath()
		c, _ := config.Load(cfgPath)
		mem = memory.New(activeStoragePath(cfgPath, c))
	}
	rep, err := conductor.Status(ctx, eng.DB, h, lab, mem)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(rep)
}
func assetCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("asset requires list or rank")
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("asset list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		assetType := fs.String("type", "", "asset type")
		contains := fs.String("contains", "", "case-insensitive value substring")
		limit := fs.Int("limit", 100, "maximum assets")
		jsonOut := fs.Bool("json", false, "JSON output")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		e, closeFn, err := loadEngine()
		if err != nil {
			return err
		}
		defer closeFn()
		assets, err := e.DB.ListAssets(ctx, *assetType, *contains, *limit)
		if err != nil {
			return err
		}
		if *jsonOut {
			return json.NewEncoder(out).Encode(assets)
		}
		for _, a := range assets {
			fmt.Fprintf(out, "%-12s %s\n", a.Type, a.Value)
		}
		return nil
	case "rank":
		fs := flag.NewFlagSet("asset rank", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		assetType := fs.String("type", "", "asset type filter")
		contains := fs.String("contains", "", "case-insensitive value substring")
		limit := fs.Int("limit", 25, "maximum ranked assets")
		jsonOut := fs.Bool("json", false, "JSON output")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		e, closeFn, err := loadEngine()
		if err != nil {
			return err
		}
		defer closeFn()
		// Pull a broader pool then rank/limit.
		pool := *limit * 10
		if pool < 100 {
			pool = 100
		}
		if pool > 1000 {
			pool = 1000
		}
		assets, err := e.DB.ListAssets(ctx, *assetType, *contains, pool)
		if err != nil {
			return err
		}
		scored := rank.ScoreAssets(assets)
		if len(scored) > *limit {
			scored = scored[:*limit]
		}
		if *jsonOut {
			return json.NewEncoder(out).Encode(scored)
		}
		for _, s := range scored {
			fmt.Fprintf(out, "%4d  %-12s %s\n", s.Score, s.Asset.Type, s.Asset.Value)
			if len(s.Reasons) > 0 {
				fmt.Fprintf(out, "      reasons: %s\n", strings.Join(s.Reasons, ", "))
			}
		}
		return nil
	default:
		return fmt.Errorf("asset requires list or rank")
	}
}

func findingCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("finding requires list|show|create|challenge|prove|retest|validate|reject|approve|report")
	}
	e, closeFn, err := loadEngine()
	if err != nil {
		return err
	}
	defer closeFn()
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("finding list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		status := fs.String("status", "", "filter by status")
		limit := fs.Int("limit", 50, "maximum findings")
		jsonOut := fs.Bool("json", false, "JSON output")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		findings, err := e.DB.ListFindings(ctx, *status, *limit)
		if err != nil {
			return err
		}
		if *jsonOut {
			return json.NewEncoder(out).Encode(findings)
		}
		for _, f := range findings {
			fmt.Fprintf(out, "%-22s %-12s %-10s %s\n", f.ID, f.Status, f.Severity, f.Title)
		}
		return nil
	case "show":
		if len(args) < 2 {
			return fmt.Errorf("finding show requires an id")
		}
		f, err := e.DB.GetFinding(ctx, args[1])
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(f)
	case "create":
		fs := flag.NewFlagSet("finding create", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		title := fs.String("title", "", "finding title")
		severity := fs.String("severity", "medium", "severity: critical|high|medium|low|info")
		asset := fs.String("asset", "", "affected asset")
		description := fs.String("description", "", "description")
		impact := fs.String("impact", "", "impact")
		repro := fs.String("reproduction", "", "reproduction steps")
		evidence := fs.String("evidence", "", "comma-separated evidence ids")
		tags := fs.String("tags", "", "comma-separated tags")
		confidence := fs.Float64("confidence", 0.5, "confidence 0-1")
		dedup := fs.String("dedup-key", "", "optional deduplication key")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if strings.TrimSpace(*title) == "" {
			return fmt.Errorf("finding create requires --title")
		}
		id := "find_" + randomHex(8)
		if *dedup == "" {
			*dedup = strings.ToLower(*title) + "|" + strings.ToLower(*asset)
		}
		if existing, ok, err := e.DB.FindFindingByDedup(ctx, *dedup); err != nil {
			return err
		} else if ok {
			fmt.Fprintf(out, "duplicate of %s\n", existing.ID)
			return json.NewEncoder(out).Encode(existing)
		}
		f := model.Finding{
			ID: id, Title: *title, Severity: *severity, Status: "candidate", Asset: *asset,
			Description: *description, Impact: *impact, Reproduction: *repro,
			EvidenceIDs: splitCSV(*evidence), Tags: splitCSV(*tags), Confidence: *confidence,
			DedupKey: *dedup, CreatedAt: timeNow(), UpdatedAt: timeNow(),
		}
		if err := e.DB.UpsertFinding(ctx, f); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(f)
	case "challenge":
		if len(args) < 2 {
			return fmt.Errorf("finding challenge requires an id")
		}
		f, err := e.DB.GetFinding(ctx, args[1])
		if err != nil {
			return err
		}
		v := validate.ChallengeFinding(f)
		validate.ApplyChallenge(&f, v)
		proof := validate.EvaluateProof(f, nil)
		validate.ApplyProofTags(&f, proof)
		// challenge never validates; status from gates + proof
		if v.Verdict != "reject" {
			f.Status = validate.StatusAfterProof(f.Status, proof)
		}
		f.UpdatedAt = timeNow()
		if err := e.DB.UpsertFinding(ctx, f); err != nil {
			return err
		}
		hint := "ares finding retest " + f.ID + "  # close proof gaps until proven=true"
		if v.Verdict == "reject" {
			hint = "not a bug — recon/failed gates"
		} else if proof.CanValidate {
			hint = "proven — ares finding validate " + f.ID
		} else if proof.Proven {
			hint = "technically proven — ares finding approve " + f.ID
		}
		return json.NewEncoder(out).Encode(map[string]any{
			"challenge": v, "proof": proof, "next_actions": proof.NextActions,
			"finding": map[string]any{
				"id": f.ID, "status": f.Status, "severity": f.Severity,
				"confidence": f.Confidence, "tags": f.Tags, "dedup": f.DedupKey,
			},
			"hint": hint,
		})
	case "prove":
		return findingProve(ctx, args[1:], out)
	case "retest":
		// Live adversarial re-checks + concrete proof checklist (model loop until proven).
		return findingRetest(ctx, args[1:], out)
	case "validate":
		// Only validates when ProofBundle.CanValidate (concrete checks Met). No ifs.
		if len(args) < 2 {
			return fmt.Errorf("finding validate requires an id")
		}
		force := false
		fs := flag.NewFlagSet("finding validate", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.BoolVar(&force, "force", false, "skip proof checklist (discouraged — not a real bug path)")
		_ = fs.Parse(args[2:])
		f, err := e.DB.GetFinding(ctx, args[1])
		if err != nil {
			return err
		}
		if force {
			f.Status = "validated"
			f.Tags = append(f.Tags, "force_validated")
			f.UpdatedAt = timeNow()
			if err := e.DB.UpsertFinding(ctx, f); err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(map[string]any{
				"warning": "force_validated — not concrete proof; do not treat as confirmed bug",
				"finding": f,
			})
		}
		v := validate.ChallengeFinding(f)
		if v.Verdict == "reject" {
			validate.ApplyChallenge(&f, v)
			f.UpdatedAt = timeNow()
			_ = e.DB.UpsertFinding(ctx, f)
			return json.NewEncoder(out).Encode(map[string]any{
				"ok": false, "challenge": v,
				"hint": "failed impact gates — rejected; not a bug",
			})
		}
		proof := validate.EvaluateProof(f, nil)
		validate.ApplyProofTags(&f, proof)
		if !proof.CanValidate {
			f.Status = validate.StatusAfterProof(f.Status, proof)
			f.UpdatedAt = timeNow()
			_ = e.DB.UpsertFinding(ctx, f)
			return json.NewEncoder(out).Encode(map[string]any{
				"ok": false, "challenge": v, "proof": proof,
				"next_actions": proof.NextActions,
				"hint":         "concrete proof incomplete — ares finding retest " + f.ID + " until proven=true",
			})
		}
		f.Status = "validated"
		f.UpdatedAt = timeNow()
		if err := e.DB.UpsertFinding(ctx, f); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{
			"ok": true, "challenge": v, "proof": proof, "status": f.Status,
			"summary": "concrete impact proven",
		})
	case "reject":
		if len(args) < 2 {
			return fmt.Errorf("finding reject requires an id")
		}
		f, err := e.DB.GetFinding(ctx, args[1])
		if err != nil {
			return err
		}
		f.Status = "rejected"
		f.UpdatedAt = timeNow()
		if err := e.DB.UpsertFinding(ctx, f); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(f)
	case "approve":
		// Human dual-control: only after technical proof checklist is complete.
		if len(args) < 2 {
			return fmt.Errorf("finding approve requires an id")
		}
		force := false
		fs := flag.NewFlagSet("finding approve", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.BoolVar(&force, "force", false, "approve without proven checklist (discouraged)")
		_ = fs.Parse(args[2:])
		f, err := e.DB.GetFinding(ctx, args[1])
		if err != nil {
			return err
		}
		if f.Status != "needs_human" && f.Status != "candidate" {
			return fmt.Errorf("approve only from needs_human or candidate (status=%s)", f.Status)
		}
		// still run challenge; reject recon
		v := validate.ChallengeFinding(f)
		if v.Verdict == "reject" {
			validate.ApplyChallenge(&f, v)
			f.UpdatedAt = timeNow()
			_ = e.DB.UpsertFinding(ctx, f)
			return json.NewEncoder(out).Encode(map[string]any{"ok": false, "challenge": v, "hint": "impact gates reject — cannot approve recon/noise"})
		}
		proof := validate.EvaluateProof(f, nil)
		if !proof.Proven && !force {
			validate.ApplyProofTags(&f, proof)
			f.UpdatedAt = timeNow()
			_ = e.DB.UpsertFinding(ctx, f)
			return json.NewEncoder(out).Encode(map[string]any{
				"ok": false, "challenge": v, "proof": proof,
				"next_actions": proof.NextActions,
				"hint":         "cannot approve without concrete proof — ares finding retest " + f.ID,
			})
		}
		if force && !proof.Proven {
			f.Tags = append(f.Tags, "force_approved_unproven")
		}
		f.Tags = append(f.Tags, "human_approved")
		// re-evaluate can_validate after human tag
		proof2 := validate.EvaluateProof(f, nil)
		validate.ApplyProofTags(&f, proof2)
		if proof2.CanValidate || (force && proof.Proven) || force {
			f.Status = "validated"
		} else {
			f.Status = "needs_human"
		}
		f.UpdatedAt = timeNow()
		if err := e.DB.UpsertFinding(ctx, f); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{
			"ok": f.Status == "validated", "status": f.Status, "id": f.ID,
			"challenge": v, "proof": proof2,
		})
	case "report":
		if len(args) < 2 {
			return fmt.Errorf("finding report requires an id")
		}
		fs := flag.NewFlagSet("finding report", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		outPath := fs.String("out", "", "write markdown report to this path")
		force := fs.Bool("force", false, "allow report from non-validated (discouraged)")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		f, err := e.DB.GetFinding(ctx, args[1])
		if err != nil {
			return err
		}
		if f.Status != "validated" && f.Status != "reported" && !*force {
			return fmt.Errorf("report requires status=validated (got %s); run: ares finding retest %s until proof.proven, then ares finding approve %s", f.Status, f.ID, f.ID)
		}
		md := renderFindingReport(f)
		if *outPath != "" {
			if err := os.MkdirAll(filepath.Dir(*outPath), 0750); err != nil {
				return err
			}
			if err := os.WriteFile(*outPath, []byte(md), 0600); err != nil {
				return err
			}
			f.Status = "reported"
			f.UpdatedAt = timeNow()
			_ = e.DB.UpsertFinding(ctx, f)
			fmt.Fprintln(out, *outPath)
			return nil
		}
		_, err = io.WriteString(out, md)
		return err
	default:
		return fmt.Errorf("unknown finding command")
	}
}

func renderFindingReport(f model.Finding) string {
	class := ""
	if len(f.Tags) > 0 {
		// prefer last specific tag / known class
		for _, t := range f.Tags {
			switch t {
			case "bola", "missing_auth", "mass_assign", "jwt", "oauth", "error", "boolean", "time",
				"oob", "file", "eval", "reflect", "reflect_ctx", "graphql", "race", "metadata":
				class = t
			}
		}
	}
	md := reportpkg.RenderMarkdown(f.Title, f.Severity, f.Asset, f.Description, f.Impact, f.Reproduction, f.EvidenceIDs, class, f.Tags, f.Confidence)
	// prepend metadata
	var b strings.Builder
	fmt.Fprintf(&b, "<!-- ares_id=%s status=%s -->\n", f.ID, f.Status)
	b.WriteString(md)
	if len(f.Tags) > 0 {
		fmt.Fprintf(&b, "\n**Tags:** %s\n", strings.Join(f.Tags, ", "))
	}
	return b.String()
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
func emptyFallback(s, def string) string {
	if strings.TrimSpace(s) == "" {
		return def
	}
	return s
}
func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func timeNow() time.Time { return time.Now().UTC() }

func defaultRegistry() *tool.Registry {
	return defaultRegistryWithSessions(nil)
}

func defaultRegistryWithSessions(sessions httpreq.SessionLoader) *tool.Registry {
	base := httpreq.Base{Sessions: sessions}
	reg := tool.NewRegistry(
		subfinder.Adapter{Binary: resolvedBundledTool("subfinder")},
		httpx.Adapter{Binary: resolvedBundledTool("httpx")},
		dns.Adapter{},
		tech.Adapter{},
		crawl.Adapter{},
		jsanalyze.Adapter{},
		httpreq.RequestAdapter{Base: base},
		httpreq.ReplayAdapter{Base: base},
		httpreq.CompareAdapter{Base: base},
	)
	reg.SetPreference("surface.discovery.passive", []string{"subfinder"})
	reg.SetPreference("http.probing", []string{"httpx"})
	reg.SetPreference("dns.resolution", []string{"dns"})
	reg.SetPreference("technology.identification", []string{"tech"})
	reg.SetPreference("web.crawling", []string{"crawl"})
	reg.SetPreference("javascript.analysis", []string{"jsanalyze"})
	reg.SetPreference("http.request.controlled", []string{"httpreq"})
	reg.SetPreference("http.replay.mutate", []string{"httpreplay"})
	reg.SetPreference("http.diff.authz", []string{"httpcompare"})
	return reg
}

func sessionCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("session requires list|create|show|set|delete|bootstrap")
	}
	configPath := activeConfigPath()
	c, err := config.Load(configPath)
	if err != nil {
		return err
	}
	storagePath := activeStoragePath(configPath, c)
	store, err := session.NewStore(filepath.Join(storagePath, "sessions"))
	if err != nil {
		return err
	}
	switch args[0] {
	case "bootstrap":
		fs := flag.NewFlagSet("session bootstrap", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		label := fs.String("label", "bootstrap", "session label")
		cookie := fs.String("cookie", "", "raw Cookie header")
		authH := fs.String("auth-header", "", "Authorization / Bearer token")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		s, err := store.Bootstrap(session.BootstrapOpts{
			Label: *label, Cookie: *cookie, AuthHeader: *authH,
		})
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{
			"session": s.Redacted(),
			"hint":    "ares identity create --role user --label a && ares identity bind --id ID --session " + s.ID,
		})
	case "list":
		items, err := store.List()
		if err != nil {
			return err
		}
		for _, s := range items {
			fmt.Fprintf(out, "%-22s %-16s cookies=%d headers=%d\n", s.ID, s.Label, len(s.Cookies), len(s.Headers))
		}
		return nil
	case "create":
		fs := flag.NewFlagSet("session create", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		label := fs.String("label", "", "session label")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		s, err := store.Create(*label)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(s.Redacted())
	case "show":
		if len(args) < 2 {
			return fmt.Errorf("session show requires id")
		}
		raw := false
		fs := flag.NewFlagSet("session show", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		fs.BoolVar(&raw, "raw", false, "include secret values")
		_ = fs.Parse(args[2:])
		s, err := store.Get(args[1])
		if err != nil {
			return err
		}
		if raw {
			return json.NewEncoder(out).Encode(s)
		}
		return json.NewEncoder(out).Encode(s.Redacted())
	case "set":
		if len(args) < 2 {
			return fmt.Errorf("session set requires id")
		}
		fs := flag.NewFlagSet("session set", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		cookie := fs.String("cookie", "", "name=value")
		header := fs.String("header", "", "Name: value")
		label := fs.String("label", "", "update label")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		s, err := store.Get(args[1])
		if err != nil {
			return err
		}
		if *label != "" {
			s.Label = *label
		}
		if *cookie != "" {
			kv := strings.SplitN(*cookie, "=", 2)
			if len(kv) != 2 {
				return fmt.Errorf("cookie must be name=value")
			}
			if s.Cookies == nil {
				s.Cookies = map[string]string{}
			}
			s.Cookies[kv[0]] = kv[1]
		}
		if *header != "" {
			i := strings.Index(*header, ":")
			if i <= 0 {
				return fmt.Errorf("header must be Name: value")
			}
			if s.Headers == nil {
				s.Headers = map[string]string{}
			}
			s.Headers[strings.TrimSpace((*header)[:i])] = strings.TrimSpace((*header)[i+1:])
		}
		if err := store.Save(s); err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(s.Redacted())
	case "delete":
		if len(args) < 2 {
			return fmt.Errorf("session delete requires id")
		}
		return store.Delete(args[1])
	default:
		return fmt.Errorf("unknown session command")
	}
}

func workflowCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("workflow requires list|run|validate")
	}
	switch args[0] {
	case "list":
		// list workflow yaml files in workflows/
		entries, err := os.ReadDir("workflows")
		if err != nil {
			return err
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".yaml") || strings.HasSuffix(e.Name(), ".yml") {
				fmt.Fprintln(out, e.Name())
			}
		}
		return nil
	case "validate":
		if len(args) < 2 {
			return fmt.Errorf("workflow validate requires path")
		}
		d, err := workflow.Load(args[1])
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Workflow valid: %s (%d steps)\n", d.ID, len(d.Steps))
		return nil
	case "run":
		if len(args) < 2 {
			return fmt.Errorf("workflow run requires path")
		}
		fs := flag.NewFlagSet("workflow run", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		inputFlags := fs.String("input", "", "comma-separated key=value inputs")
		jsonOut := fs.Bool("json", false, "JSON output")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		def, err := workflow.Load(args[1])
		if err != nil {
			return err
		}
		inputs := map[string]string{}
		for _, pair := range splitCSV(*inputFlags) {
			kv := strings.SplitN(pair, "=", 2)
			if len(kv) == 2 {
				inputs[kv[0]] = kv[1]
			}
		}
		e, closeFn, err := loadEngine()
		if err != nil {
			return err
		}
		defer closeFn()
		res, err := workflow.Execute(ctx, e, def, inputs, nil)
		if *jsonOut || err != nil {
			_ = json.NewEncoder(out).Encode(res)
			return err
		}
		fmt.Fprintf(out, "Workflow %s status=%s\n", res.WorkflowID, res.Status)
		for _, s := range res.Steps {
			fmt.Fprintf(out, "  %-16s %-10s %s\n", s.ID, s.Status, s.Error)
			if s.Capsule.RunID != "" && s.Status == "completed" {
				fmt.Fprintf(out, "    run=%s summary=%v\n", s.Capsule.RunID, s.Capsule.Summary)
			}
			if s.Note != "" {
				fmt.Fprintf(out, "    note: %s\n", s.Note)
			}
		}
		return err
	default:
		return fmt.Errorf("unknown workflow command")
	}
}

// silence unused import if candidate only used via engine
var _ = candidate.FromCapsule

func evidenceCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) < 2 || args[0] != "show" {
		return fmt.Errorf("evidence requires show <evidence-id>")
	}
	fs := flag.NewFlagSet("evidence show", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	raw := fs.Bool("raw", false, "write original evidence bytes")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	e, closeFn, err := loadEngine()
	if err != nil {
		return err
	}
	defer closeFn()
	evidence, err := e.DB.GetEvidence(ctx, args[1])
	if err != nil {
		return err
	}
	if !*raw {
		evidence.Path = ""
		return json.NewEncoder(out).Encode(evidence)
	}
	b, err := e.Artifacts.Get(evidence.Hash)
	if err != nil {
		return err
	}
	_, err = out.Write(b)
	return err
}
func initProject(out io.Writer) error {
	files := map[string]string{
		"ares.yaml": sampleConfig, "scope.yaml": sampleScope, "policies/bug-bounty-safe.yaml": samplePolicy, "workflows/passive-recon.yaml": sampleWorkflow,
	}
	for name, body := range files {
		if err := writeNew(name, []byte(body)); err != nil {
			return err
		}
	}
	for _, d := range []string{".ares/artifacts", ".ares/runs", ".ares/reports", ".ares/temp", ".ares/logs"} {
		if err := os.MkdirAll(d, 0700); err != nil {
			return err
		}
	}
	fmt.Fprintln(out, "Initialized ARES in", mustAbs("."))
	return nil
}
func writeNew(name string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(name), 0750); err != nil {
		return err
	}
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("refusing to overwrite %s", name)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err = f.Write(b); err != nil {
		return err
	}
	return f.Sync()
}
func loadEngine() (*engine.Engine, func(), error) {
	configPath := activeConfigPath()
	c, err := config.Load(configPath)
	if err != nil {
		return nil, func() {}, err
	}
	base := filepath.Dir(configPath)
	scopePath := relativeTo(base, c.ScopeFile)
	policyPath := relativeTo(base, c.PolicyFile)
	storagePath := activeStoragePath(configPath, c)
	s, err := scope.Load(scopePath)
	if err != nil {
		return nil, func() {}, err
	}
	p, err := policy.Load(policyPath)
	if err != nil {
		return nil, func() {}, err
	}
	if err = os.MkdirAll(filepath.Join(storagePath, "temp"), 0700); err != nil {
		return nil, func() {}, err
	}
	db, err := database.Open(filepath.Join(storagePath, "ares.db"))
	if err != nil {
		return nil, func() {}, err
	}
	store, err := artifact.New(filepath.Join(storagePath, "artifacts"), c.Storage.ArtifactMaxSizeMB*1024*1024)
	if err != nil {
		db.Close()
		return nil, func() {}, err
	}
	sessStore, err := session.NewStore(filepath.Join(storagePath, "sessions"))
	if err != nil {
		db.Close()
		return nil, func() {}, err
	}
	reg := defaultRegistryWithSessions(sessStore)
	e := &engine.Engine{
		Scope: s, Policy: p, Registry: reg,
		Runner:    local.Runner{BaseDir: filepath.Join(storagePath, "temp"), AllowedEnvironment: []string{"PATH"}},
		Artifacts: store, DB: db, AutoCandidates: true,
	}
	return e, func() { db.Close() }, nil
}
func runOperation(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("run requires an operation")
	}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	target := fs.String("target", "", "target domain")
	targetFile := fs.String("target-file", "", "newline-delimited targets (comments and blank lines ignored)")
	profile := fs.String("profile", "passive", "operation profile")
	maxItems := fs.Int("max-items", 100, "maximum summarized items")
	jsonOut := fs.Bool("json", false, "JSON output")
	sessionID := fs.String("session", "", "session id (auth context)")
	method := fs.String("method", "", "HTTP method for http.* ops")
	body := fs.String("body", "", "HTTP body for http.* ops")
	headers := fs.String("headers", "", "HTTP headers JSON or Name: value lines")
	mutations := fs.String("mutations", "", "comma-separated mutations for http.replay")
	sessionA := fs.String("session-a", "", "session A for http.compare")
	sessionB := fs.String("session-b", "", "session B for http.compare")
	unauth := fs.Bool("unauth", false, "compare against unauthenticated variant")
	paramFlags := fs.String("param", "", "extra params as key=value,key2=value2")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	targets, err := operationTargets(*target, *targetFile)
	if err != nil {
		return err
	}
	params := map[string]string{}
	if *method != "" {
		params["method"] = *method
	}
	if *body != "" {
		params["body"] = *body
	}
	if *headers != "" {
		params["headers"] = *headers
	}
	if *mutations != "" {
		params["mutations"] = *mutations
	}
	if *sessionID != "" {
		params["session_id"] = *sessionID
	}
	if *sessionA != "" {
		params["session_a"] = *sessionA
	}
	if *sessionB != "" {
		params["session_b"] = *sessionB
	}
	if *unauth {
		params["unauth"] = "1"
	}
	for _, pair := range splitCSV(*paramFlags) {
		kv := strings.SplitN(pair, "=", 2)
		if len(kv) == 2 {
			params[kv[0]] = kv[1]
		}
	}
	e, closeFn, err := loadEngine()
	if err != nil {
		return err
	}
	defer closeFn()
	if len(targets) == 1 {
		c, execErr := e.Execute(ctx, operation.Request{Operation: args[0], Target: targets[0], Profile: *profile, MaxItems: *maxItems, Params: params, AuthContextID: *sessionID})
		if *jsonOut || execErr != nil {
			_ = json.NewEncoder(out).Encode(c)
		} else {
			printCapsule(out, args[0], targets[0], c)
		}
		return execErr
	}
	type result struct {
		Target  string            `json:"target"`
		Capsule operation.Capsule `json:"capsule"`
		Error   string            `json:"error,omitempty"`
	}
	results := make([]result, 0, len(targets))
	var failed int
	for _, current := range targets {
		c, execErr := e.Execute(ctx, operation.Request{Operation: args[0], Target: current, Profile: *profile, MaxItems: *maxItems, Params: params, AuthContextID: *sessionID})
		r := result{Target: current, Capsule: c}
		if execErr != nil {
			r.Error = execErr.Error()
			failed++
		}
		results = append(results, r)
		if !*jsonOut {
			printCapsule(out, args[0], current, c)
			if r.Error != "" {
				fmt.Fprintln(out, "Error         ", r.Error)
			}
		}
	}
	if *jsonOut {
		_ = json.NewEncoder(out).Encode(results)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d targets failed", failed, len(targets))
	}
	return nil
}

func operationTargets(target, targetFile string) ([]string, error) {
	if target != "" && targetFile != "" {
		return nil, fmt.Errorf("use either --target or --target-file, not both")
	}
	if targetFile == "" {
		if strings.TrimSpace(target) == "" {
			return nil, fmt.Errorf("run requires --target or --target-file")
		}
		return []string{strings.TrimSpace(target)}, nil
	}
	f, err := os.Open(targetFile)
	if err != nil {
		return nil, fmt.Errorf("open target file: %w", err)
	}
	defer f.Close()
	seen := make(map[string]struct{})
	var targets []string
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		value := strings.TrimSpace(scanner.Text())
		if value == "" || strings.HasPrefix(value, "#") {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		targets = append(targets, value)
		if len(targets) > 1000 {
			return nil, fmt.Errorf("target file exceeds the 1000-target safety limit")
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read target file: %w", err)
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("target file contains no targets")
	}
	return targets, nil
}
func printCapsule(w io.Writer, op, target string, c operation.Capsule) {
	fmt.Fprintf(w, "ARES  %s\n\nTarget        %s\nStatus        %s\n", op, target, c.Status)
	keys := make([]string, 0, len(c.Summary))
	for k := range c.Summary {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "%-22s%d\n", k, c.Summary[k])
	}
	if c.Cached {
		fmt.Fprintln(w, "Cached                yes")
	}
	if len(c.HighValueObservations) > 0 {
		fmt.Fprintln(w, "Observations")
		limit := len(c.HighValueObservations)
		if limit > 12 {
			limit = 12
		}
		for _, o := range c.HighValueObservations[:limit] {
			fmt.Fprintf(w, "  - %-18s %s\n", o.Type, o.Asset)
		}
		if len(c.HighValueObservations) > limit {
			fmt.Fprintf(w, "  … %d more\n", len(c.HighValueObservations)-limit)
		}
	}
	if len(c.Candidates) > 0 {
		fmt.Fprintln(w, "Candidates            ", strings.Join(c.Candidates, ", "))
	}
	if len(c.SuggestedNextOperations) > 0 {
		fmt.Fprintln(w, "Next                  ", strings.Join(c.SuggestedNextOperations, ", "))
	}
	if len(c.Artifacts) > 0 {
		fmt.Fprintln(w, "Evidence              ", c.Artifacts[0])
	}
}
func scopeCommand(args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("scope requires validate or show")
	}
	file := ""
	if len(args) > 1 {
		file = args[1]
	} else {
		configPath := activeConfigPath()
		cfg, err := config.Load(configPath)
		if err != nil {
			return err
		}
		file = relativeTo(filepath.Dir(configPath), cfg.ScopeFile)
	}
	m, err := scope.Load(file)
	if err != nil {
		return err
	}
	if args[0] == "validate" {
		fmt.Fprintln(out, "Scope valid:", m.Name)
		return nil
	}
	if args[0] == "show" {
		return json.NewEncoder(out).Encode(m)
	}
	return fmt.Errorf("unknown scope command")
}
func operationCommand(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "list" {
		for _, d := range operation.List() {
			fmt.Fprintf(out, "%-20s %-10s %s\n", d.ID, d.Risk, d.Description)
		}
		return nil
	}
	if args[0] == "describe" && len(args) > 1 {
		d, err := operation.Get(args[1])
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(d)
	}
	return fmt.Errorf("unknown operation command")
}
func toolCommand(ctx context.Context, args []string, out io.Writer) error {
	reg := defaultRegistry()
	if len(args) == 0 || args[0] == "list" {
		for _, a := range reg.List() {
			h := a.Health(ctx)
			fmt.Fprintf(out, "%-12s available=%-5v %s\n", a.Name(), h.Available, h.Message)
		}
		return nil
	}
	if args[0] == "health" || args[0] == "inspect" {
		for _, a := range reg.List() {
			if len(args) == 1 || a.Name() == args[1] {
				h := a.Health(ctx)
				_ = json.NewEncoder(out).Encode(map[string]any{"name": a.Name(), "description": a.Description(), "capabilities": a.Capabilities(), "risk": a.Risk(), "health": h})
			}
		}
		return nil
	}
	return fmt.Errorf("unknown tool command")
}
func doctor(ctx context.Context, args []string, out io.Writer) error {
	_, goErr := exec.LookPath("go")
	_, dockerErr := exec.LookPath("docker")
	configPath := activeConfigPath()
	scopePresent := false
	statePath := ""
	if c, err := config.Load(configPath); err == nil {
		scopePresent = fileExists(relativeTo(filepath.Dir(configPath), c.ScopeFile))
		statePath = activeStoragePath(configPath, c)
	}
	tools := map[string]any{}
	for _, a := range defaultRegistry().List() {
		tools[a.Name()] = a.Health(ctx)
	}
	browserPath := assessment.DetectBrowserExecutable()
	report := map[string]any{"version": version, "platform": fmt.Sprintf("%s/%s", runtimeGOOS(), runtimeGOARCH()), "go_available": goErr == nil, "docker_available": dockerErr == nil, "browser_available": browserPath != "", "browser_mode": "cdp-pipe", "browser_path": browserPath, "tools": tools, "config_present": fileExists(configPath), "config_path": configPath, "scope_present": scopePresent, "state_path": statePath}
	if len(args) > 0 && args[0] == "--json" {
		return json.NewEncoder(out).Encode(report)
	}
	keys := make([]string, 0, len(report))
	for k := range report {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(out, "%-20s %v\n", k, report[k])
	}
	return nil
}
func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
func mustAbs(p string) string  { v, _ := filepath.Abs(p); return v }
func exitCode(error) int       { return 1 }
func activeConfigPath() string {
	if p := os.Getenv("ARES_CONFIG"); p != "" {
		return p
	}
	if p := persistedActiveConfig(); p != "" {
		return p
	}
	return "ares.yaml"
}
func activeStoragePath(configPath string, c config.Config) string {
	if p := os.Getenv("ARES_STATE_DIR"); p != "" {
		return p
	}
	base := relativeTo(filepath.Dir(configPath), c.Storage.Directory)
	if b, err := os.ReadFile(filepath.Join(base, "active-state")); err == nil {
		if p := strings.TrimSpace(string(b)); p != "" {
			return p
		}
	}
	return base
}
func rememberActiveStorage(configPath string, c config.Config, stateDir string) error {
	base := relativeTo(filepath.Dir(configPath), c.Storage.Directory)
	if err := os.MkdirAll(base, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(base, "active-state"), []byte(stateDir+"\n"), 0o600)
}
func resolvedBundledTool(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	executable := platformpkg.ExecutableName(name)
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), executable))
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates, filepath.Join(cwd, ".ares", "bin", executable))
	}
	for _, p := range candidates {
		if platformpkg.IsExecutableFile(p) {
			return p
		}
	}
	return executable
}
func relativeTo(base, value string) string {
	if filepath.IsAbs(value) {
		return value
	}
	return filepath.Join(base, value)
}

// Kept behind functions so tests may replace platform reporting without process tricks.
var runtimeGOOS = func() string { return goos }
var runtimeGOARCH = func() string { return goarch }

const sampleConfig = `version: 1
project:
  name: ares-example
storage:
  directory: .ares
  artifact_max_size_mb: 250
execution:
  default_runner: local
  max_concurrency: 10
  default_timeout: 10m
scope_file: scope.yaml
policy_file: policies/bug-bounty-safe.yaml
`
const sampleScope = `version: 1
name: example-authorized-engagement
allowed_domains:
  - example.com
  - "*.example.com"
allowed_ips: []
exclusions: []
allowed_ports: [80, 443]
allowed_url_paths: ["/*"]
max_request_rate: 5
max_concurrency: 5
max_runtime: 30m
`
const samplePolicy = `version: 1
name: bug-bounty-safe
allowed_operations:
  - surface.discover
  - dns.resolve
  - host.probe
  - technology.identify
  - web.crawl
  - js.analyze
  - http.request
  - http.replay
  - http.compare
allowed_risk_classes: [passive, safe]
allowed_tools: [subfinder, httpx, dns, tech, crawl, jsanalyze, httpreq, httpreplay, httpcompare]
denied_tools: []
require_approval: [intrusive]
max_runtime: 30m
`
const sampleWorkflow = `id: recon-pipeline
version: 1
description: Discovery → DNS → probe → tech → crawl → JS analysis for an authorized root domain
inputs:
  root_domain: {type: string, required: true}
steps:
  - id: discover
    operation: surface.discover
    with: {target: "${inputs.root_domain}", profile: passive}
  - id: resolve
    operation: dns.resolve
    with: {target: "${inputs.root_domain}", profile: passive}
  - id: probe
    operation: host.probe
    with: {target: "${inputs.root_domain}", profile: safe}
  - id: tech
    operation: technology.identify
    with: {target: "${inputs.root_domain}", profile: safe}
  - id: crawl
    operation: web.crawl
    with: {target: "${inputs.root_domain}", profile: safe}
  - id: js
    operation: js.analyze
    with: {target: "${inputs.root_domain}", profile: safe}
`
