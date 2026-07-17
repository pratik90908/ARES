package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/pratik90908/ARES/internal/conductor"
	"github.com/pratik90908/ARES/internal/config"
	"github.com/pratik90908/ARES/internal/exchange"
	"github.com/pratik90908/ARES/internal/form"
	"github.com/pratik90908/ARES/internal/graph"
	"github.com/pratik90908/ARES/internal/guard"
	"github.com/pratik90908/ARES/internal/har"
	"github.com/pratik90908/ARES/internal/hunt"
	"github.com/pratik90908/ARES/internal/identity"
	"github.com/pratik90908/ARES/internal/memory"
	"github.com/pratik90908/ARES/internal/oob"
	"github.com/pratik90908/ARES/internal/pack/auth"
	"github.com/pratik90908/ARES/internal/pack/authz"
	"github.com/pratik90908/ARES/internal/pack/inject"
	"github.com/pratik90908/ARES/internal/param"
	"github.com/pratik90908/ARES/internal/payload"
	"github.com/pratik90908/ARES/internal/rate"
	"github.com/pratik90908/ARES/internal/scope"
	"github.com/pratik90908/ARES/internal/session"
	"github.com/pratik90908/ARES/internal/validate"
	"time"
)

// loadHuntRuntime wires identity/graph/exchange/hunt/oob for CLI commands.
func loadHuntRuntime() (*identity.Lab, *graph.Store, *exchange.Engine, *hunt.Engine, *oob.Store, func(), error) {
	e, closeFn, err := loadEngine()
	if err != nil {
		return nil, nil, nil, nil, nil, closeFn, err
	}
	configPath := activeConfigPath()
	c, err := config.Load(configPath)
	if err != nil {
		closeFn()
		return nil, nil, nil, nil, nil, func() {}, err
	}
	storagePath := activeStoragePath(configPath, c)
	sess, err := session.NewStore(filepath.Join(storagePath, "sessions"))
	if err != nil {
		closeFn()
		return nil, nil, nil, nil, nil, func() {}, err
	}
	lab := identity.NewLab(e.DB, sess)
	g := graph.New(e.DB)
	ex := exchange.NewGuarded(e.DB, lab, guard.New(e.Scope, e.Policy, c.Execution.MaxConcurrency))
	h := hunt.New(e.DB, g)
	h.Mem = memory.New(storagePath)
	o := oob.New(e.DB, "")
	return lab, g, ex, h, o, closeFn, nil
}

func identityCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("identity requires create|list|show|bind|claim|owned|bootstrap")
	}
	lab, _, _, _, _, closeFn, err := loadHuntRuntime()
	if err != nil {
		return err
	}
	defer closeFn()
	switch args[0] {
	case "bootstrap":
		// One-shot: cookie/auth → session → identity (for dual BOLA)
		fs := flag.NewFlagSet("identity bootstrap", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		role := fs.String("role", "user", "role")
		label := fs.String("label", "", "label (a|b|admin)")
		cookie := fs.String("cookie", "", "raw Cookie header value")
		authH := fs.String("auth-header", "", "Authorization header or bare Bearer token")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *cookie == "" && *authH == "" {
			return fmt.Errorf("identity bootstrap requires --cookie and/or --auth-header")
		}
		res, err := lab.Bootstrap(ctx, *role, *label, *cookie, *authH)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(res)
	case "create":
		fs := flag.NewFlagSet("identity create", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		role := fs.String("role", "user", "role: user-a|user-b|admin|anon|custom")
		label := fs.String("label", "", "label")
		sess := fs.Bool("session", true, "create bound session")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		id, err := lab.Create(ctx, *role, *label, *sess)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(id.Compact())
	case "list":
		ids, err := lab.List(ctx)
		if err != nil {
			return err
		}
		compact := make([]map[string]any, 0, len(ids))
		for _, id := range ids {
			compact = append(compact, id.Compact())
		}
		return json.NewEncoder(out).Encode(compact)
	case "show":
		if len(args) < 2 {
			return fmt.Errorf("identity show requires id")
		}
		id, err := lab.Get(ctx, args[1])
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(id.Compact())
	case "bind":
		fs := flag.NewFlagSet("identity bind", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		id := fs.String("id", "", "identity id")
		sid := fs.String("session", "", "session id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *id == "" || *sid == "" {
			return fmt.Errorf("--id and --session required")
		}
		return lab.BindSession(ctx, *id, *sid)
	case "claim":
		fs := flag.NewFlagSet("identity claim", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		id := fs.String("id", "", "identity id")
		ot := fs.String("type", "resource", "object type")
		oid := fs.String("object", "", "object id")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		o, err := lab.Claim(ctx, *id, *ot, *oid, "cli")
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(o)
	case "owned":
		if len(args) < 2 {
			return fmt.Errorf("identity owned requires id")
		}
		rows, err := lab.OwnedBy(ctx, args[1])
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(rows)
	default:
		return fmt.Errorf("unknown identity command")
	}
}

func graphCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("graph requires ingest|rank|authz")
	}
	_, g, _, _, _, closeFn, err := loadHuntRuntime()
	if err != nil {
		return err
	}
	defer closeFn()
	switch args[0] {
	case "ingest":
		fs := flag.NewFlagSet("graph ingest", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		url := fs.String("url", "", "url to ingest")
		auth := fs.Bool("auth-required", false, "mark auth required")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *url == "" {
			return fmt.Errorf("--url required")
		}
		props := map[string]string{}
		if *auth {
			props["auth_required"] = "1"
		}
		n, err := g.IngestURL(ctx, *url, props)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"id": n.ID, "value": n.Value, "score": n.Score, "props": n.Props})
	case "rank":
		fs := flag.NewFlagSet("graph rank", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		kind := fs.String("kind", "endpoint", "node kind")
		limit := fs.Int("limit", 25, "limit")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		nodes, err := g.Rank(ctx, *kind, *limit)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(graph.CompactNodes(nodes, *limit))
	case "authz":
		fs := flag.NewFlagSet("graph authz", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		limit := fs.Int("limit", 25, "limit")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		nodes, err := g.AuthzCandidates(ctx, *limit)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(graph.CompactNodes(nodes, *limit))
	default:
		return fmt.Errorf("unknown graph command")
	}
}

func exchangeCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("exchange requires capture|mutate|show|diff")
	}
	lab, g, ex, _, _, closeFn, err := loadHuntRuntime()
	if err != nil {
		return err
	}
	defer closeFn()
	_ = lab
	switch args[0] {
	case "capture":
		fs := flag.NewFlagSet("exchange capture", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		target := fs.String("target", "", "url")
		method := fs.String("method", "GET", "method")
		body := fs.String("body", "", "body")
		identityID := fs.String("identity", "", "identity id")
		ingest := fs.Bool("ingest", true, "ingest into attack graph")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *target == "" {
			return fmt.Errorf("--target required")
		}
		e, err := ex.Capture(ctx, *method, *target, *body, map[string]string{}, *identityID)
		if err != nil {
			return err
		}
		if *ingest {
			props := map[string]string{}
			if e.StatusCode == 401 || e.StatusCode == 403 {
				props["auth_required"] = "1"
			}
			_, _ = g.IngestURL(ctx, *target, props)
		}
		return json.NewEncoder(out).Encode(e.Compact())
	case "mutate":
		fs := flag.NewFlagSet("exchange mutate", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		id := fs.String("id", "", "base exchange id")
		mutations := fs.String("mutations", "", "comma mutations (strip_auth,get_only,...)")
		identityID := fs.String("identity", "", "identity for replay")
		replace := fs.String("replace", "", "slot=value,slot2=value2")
		paramWhere := fs.String("where", "", "inject where: query|body_form|body_json|header|path|cookie")
		paramName := fs.String("param", "", "param name (or path segment value)")
		paramValue := fs.String("value", "", "inject value")
		payloadID := fs.String("payload", "", "payload id from ares payload list")
		transforms := fs.String("transform", "", "comma transforms for payload")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		base, err := ex.Load(ctx, *id)
		if err != nil {
			return err
		}
		repl := map[string]string{}
		for _, p := range splitCSV(*replace) {
			kv := strings.SplitN(p, "=", 2)
			if len(kv) == 2 {
				repl[kv[0]] = kv[1]
			}
		}
		val := *paramValue
		if *payloadID != "" {
			rendered, err := payload.Render(*payloadID, splitCSV(*transforms))
			if err != nil {
				return err
			}
			val = rendered
		}
		muts := splitCSV(*mutations)
		if len(muts) == 1 && muts[0] == "" {
			muts = nil
		}
		opts := exchange.MutateOpts{
			Mutations: muts, IdentityID: *identityID, SlotReplacements: repl,
			ParamWhere: *paramWhere, ParamName: *paramName, ParamValue: val,
		}
		e, err := ex.MutateWith(ctx, base, opts)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(e.Compact())
	case "show":
		if len(args) < 2 {
			return fmt.Errorf("exchange show requires id")
		}
		e, err := ex.Load(ctx, args[1])
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(e.Compact())
	case "diff":
		fs := flag.NewFlagSet("exchange diff", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		a := fs.String("a", "", "exchange a")
		b := fs.String("b", "", "exchange b")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		ea, err := ex.Load(ctx, *a)
		if err != nil {
			return err
		}
		eb, err := ex.Load(ctx, *b)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(exchange.DiffAuthz(ea, eb))
	default:
		return fmt.Errorf("unknown exchange command")
	}
}

func huntCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("hunt requires seed|next|tick|auto|list|done|reject|enqueue|requeue|purge")
	}
	lab, g, ex, h, o, closeFn, err := loadHuntRuntime()
	if err != nil {
		return err
	}
	defer closeFn()
	// wire rate from scope if available
	if sc, err := loadScopeForRate(); err == nil && sc > 0 {
		rate.SetGlobal(sc, 2)
	}
	switch args[0] {
	case "tick":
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
		deps := conductor.Deps{Hunt: h, Ex: ex, Lab: lab, DB: eng.DB, Mem: mem}
		deps.OOBCallback = func(id string) string {
			t, err := o.Get(ctx, id)
			if err != nil {
				return ""
			}
			return t.Callback
		}
		tr, err := conductor.Tick(ctx, deps)
		if err != nil {
			return err
		}
		_ = g
		return json.NewEncoder(out).Encode(tr)
	case "auto":
		// Multi-tick until blocked/finding/empty — one agent turn
		fs := flag.NewFlagSet("hunt auto", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		max := fs.Int("max", 8, "max ticks")
		compactOut := fs.Bool("compact", true, "compact summary (set false for full ticks)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		eng, close2, err := loadEngine()
		if err != nil {
			return err
		}
		defer close2()
		mem := h.Mem
		deps := conductor.Deps{Hunt: h, Ex: ex, Lab: lab, DB: eng.DB, Mem: mem}
		deps.OOBCallback = func(id string) string {
			t, err := o.Get(ctx, id)
			if err != nil {
				return ""
			}
			return t.Callback
		}
		ar, err := conductor.Auto(ctx, deps, conductor.AutoOpts{
			MaxTicks: *max, StopOnFinding: true, StopOnBlocked: true, StopOnEmpty: true,
		})
		if err != nil {
			return err
		}
		if *compactOut {
			return json.NewEncoder(out).Encode(conductor.CompactAuto(ar))
		}
		return json.NewEncoder(out).Encode(ar)
	case "seed":
		fs := flag.NewFlagSet("hunt seed", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		a := fs.String("identity-a", "", "identity A")
		b := fs.String("identity-b", "", "identity B")
		limit := fs.Int("limit", 15, "max hypotheses")
		from := fs.String("from", "inject", "inject|graph (default inject = semantic critical-first)")
		target := fs.String("target", "", "url for inject seeding")
		body := fs.String("body", "", "optional body for inject seeding")
		family := fs.String("family", "all", "cmd|ssti|sqli|ssrf|xxe|lfi|xss|all")
		mode := fs.String("mode", "critical", "critical (semantic) | full")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *from == "inject" || *from == "critical" {
			if *target == "" {
				return fmt.Errorf("hunt seed --from inject requires --target")
			}
			n, err := h.SeedInjectionMode(ctx, *target, *body, *family, *mode, *limit)
			if err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(map[string]any{
				"seeded": n, "from": "inject", "family": *family, "mode": *mode,
				"target_class":     hunt.ClassifyTarget(*target),
				"families":         hunt.FamiliesForTarget(*target, *mode),
				"capability_packs": hunt.CapabilityPacksForTarget(*target),
				"auth_packs":       hunt.AuthPacksForTarget(*target), // subset of capability_packs
				"note":             "diverse seed: inject+auth+authz+live by capability; no cmd on OIDC controls",
			})
		}
		n, err := h.SeedFromGraph(ctx, *a, *b, *limit)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{
			"seeded": n, "from": "graph",
			"note": "authz hyps blocked until identities; ares hunt requeue --session after bootstrap",
		})
	case "requeue":
		fs := flag.NewFlagSet("hunt requeue", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		sessionOnly := fs.Bool("session", true, "only requeue session-blocked hyps")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		n, err := h.RequeueBlocked(ctx, *sessionOnly)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{
			"requeued": n, "hint": "ares hunt auto",
		})
	case "purge":
		// Drop wasteful queued hyps (cmd on oauth, etc.)
		n, err := h.PurgeWaste(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"purged": n, "hint": "ares hunt seed --from inject --target URL"})
	case "next":
		hyp, err := h.Next(ctx)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(hyp.Compact())
	case "list":
		fs := flag.NewFlagSet("hunt list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		status := fs.String("status", "", "filter")
		limit := fs.Int("limit", 20, "limit")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		rows, err := h.List(ctx, *status, *limit)
		if err != nil {
			return err
		}
		compact := make([]map[string]any, 0, len(rows))
		for _, r := range rows {
			compact = append(compact, r.Compact())
		}
		return json.NewEncoder(out).Encode(compact)
	case "done", "reject":
		if len(args) < 2 {
			return fmt.Errorf("hunt %s requires id", args[0])
		}
		status := "done"
		if args[0] == "reject" {
			status = "rejected"
		}
		return h.Complete(ctx, args[1], status, nil)
	case "enqueue":
		fs := flag.NewFlagSet("hunt enqueue", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		class := fs.String("class", "recon", "class")
		target := fs.String("target", "", "target")
		reason := fs.String("reason", "", "reason")
		pri := fs.Int("priority", 50, "priority")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		hyp, err := h.Enqueue(ctx, *class, *target, *reason, *pri, map[string]any{"target": *target})
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(hyp.Compact())
	default:
		return fmt.Errorf("unknown hunt command")
	}
}

func packCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) < 1 {
		return fmt.Errorf("pack requires run|list")
	}
	if args[0] == "list" {
		return json.NewEncoder(out).Encode(allPacks())
	}
	if args[0] != "run" {
		return fmt.Errorf("pack requires run <name> or list")
	}
	if len(args) < 2 {
		return fmt.Errorf("pack run requires name (see ares pack list)")
	}
	lab, g, ex, _, o, closeFn, err := loadHuntRuntime()
	if err != nil {
		return err
	}
	defer closeFn()
	eng, close2, err := loadEngine()
	if err != nil {
		return err
	}
	defer close2()

	name := args[1]
	ctx = guard.WithPack(ctx, name)
	fs := flag.NewFlagSet("pack run", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	target := fs.String("target", "", "url")
	method := fs.String("method", "GET", "method")
	body := fs.String("body", "", "body")
	a := fs.String("identity-a", "", "identity A")
	b := fs.String("identity-b", "", "identity B (empty=unauth)")
	obj := fs.String("object", "", "object id to substitute for B")
	methods := fs.String("methods", "", "extra methods for BOLA comma-list")
	methodOverride := fs.Bool("method-override", false, "try X-HTTP-Method-Override")
	paramName := fs.String("param", "", "parameter name")
	where := fs.String("where", "", "query|body_form|body_json|header|path|cookie")
	stage := fs.String("stage", "auto", "auto|probe|confirm|escalate")
	waf := fs.String("waf", "auto", "off|auto|full")
	maxP := fs.Int("max-payloads", 24, "max requests")
	identity := fs.String("identity", "", "session identity for inject packs")
	allowTime := fs.Bool("allow-time", false, "enable time-based probes")
	allowEsc := fs.Bool("allow-escalate", false, "enable escalate-tier payloads")
	oobURL := fs.String("oob", "", "OOB collaborator base URL")
	oobID := fs.String("oob-id", "", "existing oob token id to poll")
	token := fs.String("token", "", "JWT for auth.jwt")
	clientID := fs.String("client-id", "", "OAuth client_id for auth.ropc")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}

	injectOpts := func() inject.Options {
		opts := inject.Options{
			Target: *target, Method: *method, Body: *body,
			IdentityID: firstNonEmpty(*identity, *a),
			ParamWhere: *where, ParamName: *paramName,
			Stage: *stage, MaxPayloads: *maxP,
			WAF:       payload.WAFMode(*waf),
			AllowTime: *allowTime, AllowEscalate: *allowEsc,
			OOBCallback: *oobURL,
		}
		if *oobID != "" {
			tok, err := o.Get(ctx, *oobID)
			if err == nil {
				if opts.OOBCallback == "" {
					opts.OOBCallback = tok.Callback
				}
				id := *oobID
				opts.PollOOB = func(ctx context.Context) (int, error) {
					t, err := o.Poll(ctx, id)
					if err != nil {
						return 0, err
					}
					return len(t.Hits), nil
				}
			}
		}
		return opts
	}

	switch name {
	case "authz.bola":
		if *target == "" || *a == "" {
			return fmt.Errorf("authz.bola requires --target and --identity-a")
		}
		_, _ = g.IngestURL(ctx, *target, map[string]string{"auth_required": "1"})
		res, err := authz.RunBOLAOpts(ctx, ex, lab, eng.DB, authz.BOLAOptions{
			Target: *target, Method: *method, Body: *body,
			IdentityA: *a, IdentityB: *b, ObjectID: *obj,
			AlsoTryMethods: splitCSV(*methods), MethodOverride: *methodOverride,
		})
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(res.Compact)
	case "authz.mass_assign":
		if *target == "" {
			return fmt.Errorf("authz.mass_assign requires --target")
		}
		if *method == "GET" {
			*method = "POST"
		}
		res, err := authz.RunMassAssign(ctx, ex, lab, eng.DB, *target, *method, *body, firstNonEmpty(*identity, *a))
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(res.Compact)
	case "auth.jwt":
		if *target == "" {
			return fmt.Errorf("auth.jwt requires --target")
		}
		res, err := auth.RunJWT(ctx, ex, eng.DB, *target, *method, *token, firstNonEmpty(*identity, *a))
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(res.Compact)
	case "auth.oauth":
		if *target == "" {
			return fmt.Errorf("auth.oauth requires --target")
		}
		res, err := auth.RunOAuth(ctx, ex, eng.DB, *target, *method, firstNonEmpty(*identity, *a))
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(res.Compact)
	case "auth.ropc", "auth.oidc":
		if *target == "" {
			return fmt.Errorf("auth.ropc requires --target (token endpoint or authorize URL)")
		}
		res, err := auth.RunROPC(ctx, ex, eng.DB, *target, *clientID, "", "")
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(res.Compact)
	case "live.cors":
		if *target == "" {
			return fmt.Errorf("live.cors requires --target")
		}
		dec := validate.LiveCORS(ctx, ex, *target, "")
		if dec.AllowCandidate {
			pr, _ := validate.Promote(ctx, eng.DB, validate.Signal{
				Class: "cors", Pack: "live.cors", Tags: []string{"cors", "confirmed"},
				Confirmed: true, Confidence: 0.85, Severity: dec.Severity, Target: *target,
				PreflightACAO: "https://evil.ares-prove.example", PreflightACAC: true,
				ResponseACAO: "https://evil.ares-prove.example", ResponseACAC: true, BodySensitive: true, Reason: dec.Reason,
			}, "CORS misconfiguration on "+*target, dec.Reason, "ares pack run live.cors --target "+*target, dec.EvidenceIDs, validate.PromoteOpts{})
			return json.NewEncoder(out).Encode(map[string]any{"decision": validate.CompactLive(dec, nil), "finding": pr.Finding, "promoted": pr.Created, "skipped": pr.Skipped})
		}
		return json.NewEncoder(out).Encode(validate.CompactLive(dec, nil))
	case "live.redirect":
		if *target == "" || *paramName == "" {
			return fmt.Errorf("live.redirect requires --target and --param")
		}
		dec, follow, err := validate.LiveRedirect(ctx, ex, *target, *paramName, firstNonEmpty(*identity, *a))
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(validate.CompactLive(dec, map[string]any{"follow": follow}))
	case "inject.sqli", "inject.xss", "inject.ssrf", "inject.ssti", "inject.lfi", "inject.cmd", "inject.xxe", "inject.race", "inject.graphql":
		if *target == "" {
			return fmt.Errorf("%s requires --target", name)
		}
		opts := injectOpts()
		var res inject.Result
		switch name {
		case "inject.sqli":
			res, err = inject.RunSQLi(ctx, ex, eng.DB, opts)
		case "inject.xss":
			res, err = inject.RunXSS(ctx, ex, eng.DB, opts)
		case "inject.ssrf":
			res, err = inject.RunSSRF(ctx, ex, eng.DB, opts)
		case "inject.ssti":
			res, err = inject.RunSSTI(ctx, ex, eng.DB, opts)
		case "inject.lfi":
			res, err = inject.RunLFI(ctx, ex, eng.DB, opts)
		case "inject.cmd":
			res, err = inject.RunCMD(ctx, ex, eng.DB, opts)
		case "inject.xxe":
			res, err = inject.RunXXE(ctx, ex, eng.DB, opts)
		case "inject.race":
			res, err = inject.RunRace(ctx, ex, eng.DB, opts)
		case "inject.graphql":
			res, err = inject.RunGraphQL(ctx, ex, eng.DB, opts)
		}
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(res.Compact)
	default:
		return fmt.Errorf("unknown pack %q (ares pack list)", name)
	}
}

func allPacks() []map[string]string {
	return []map[string]string{
		{"name": "authz.bola", "class": "authz", "desc": "BOLA/IDOR multi-method dual-identity differential"},
		{"name": "authz.mass_assign", "class": "authz", "desc": "Privilege/price field mass assignment"},
		{"name": "auth.jwt", "class": "auth", "desc": "JWT alg none / claim tamper / empty sig"},
		{"name": "auth.oauth", "class": "auth", "desc": "OAuth redirect_uri / state issues"},
		{"name": "auth.ropc", "class": "auth", "desc": "OIDC password grant (ROPC) on public clients"},
		{"name": "live.cors", "class": "live", "desc": "CORS preflight and readable data-response proof"},
		{"name": "live.redirect", "class": "live", "desc": "External redirect-chain proof"},
		{"name": "inject.sqli", "class": "inject", "desc": "SQL injection adaptive ladder + WAF"},
		{"name": "inject.xss", "class": "inject", "desc": "Reflected XSS canary + context breakout"},
		{"name": "inject.ssrf", "class": "inject", "desc": "SSRF OOB/file/metadata"},
		{"name": "inject.ssti", "class": "inject", "desc": "Server-side template injection"},
		{"name": "inject.lfi", "class": "inject", "desc": "Path traversal / LFI"},
		{"name": "inject.cmd", "class": "inject", "desc": "OS command injection (time/OOB)"},
		{"name": "inject.xxe", "class": "inject", "desc": "XML external entity"},
		{"name": "inject.race", "class": "inject", "desc": "Concurrent request race probe"},
		{"name": "inject.graphql", "class": "inject", "desc": "GraphQL introspection / error leak"},
	}
}

func payloadCommand(args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("payload requires list|show|render|transforms|params")
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("payload list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		family := fs.String("family", "", "sqli|xss|ssrf|ssti|…")
		tier := fs.String("tier", "", "probe|confirm|escalate")
		values := fs.Bool("values", false, "include payload values (default: compact ids only)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *family == "" {
			return json.NewEncoder(out).Encode(map[string]any{"families": payload.Families()})
		}
		if *values {
			return json.NewEncoder(out).Encode(payload.List(payload.Family(*family), payload.Tier(*tier)))
		}
		return json.NewEncoder(out).Encode(payload.CompactList(payload.Family(*family), payload.Tier(*tier)))
	case "show":
		if len(args) < 2 {
			return fmt.Errorf("payload show requires id")
		}
		p, ok := payload.Get(args[1])
		if !ok {
			return fmt.Errorf("unknown payload %q", args[1])
		}
		return json.NewEncoder(out).Encode(p)
	case "render":
		fs := flag.NewFlagSet("payload render", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		id := fs.String("id", "", "payload id")
		transforms := fs.String("transform", "", "comma transforms")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *id == "" && len(fs.Args()) > 0 {
			*id = fs.Args()[0]
		}
		if *id == "" {
			return fmt.Errorf("--id required")
		}
		v, err := payload.Render(*id, splitCSV(*transforms))
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(map[string]any{"id": *id, "value": v, "transforms": splitCSV(*transforms)})
	case "transforms":
		return json.NewEncoder(out).Encode(payload.DefaultTransformSets())
	case "params":
		fs := flag.NewFlagSet("payload params", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		target := fs.String("target", "", "url")
		body := fs.String("body", "", "body")
		family := fs.String("family", "", "optional pack family rank")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *target == "" {
			return fmt.Errorf("--target required")
		}
		slots := param.Detect(*target, *body, nil)
		if *family != "" {
			slots = param.RankForPack(slots, *family)
		}
		return json.NewEncoder(out).Encode(param.Compact(slots, 30))
	default:
		return fmt.Errorf("unknown payload command")
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func oobCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("oob requires create|poll|hit|serve")
	}
	if args[0] == "serve" {
		return oobServe(ctx, args[1:], out)
	}
	_, _, _, _, o, closeFn, err := loadHuntRuntime()
	if err != nil {
		return err
	}
	defer closeFn()
	switch args[0] {
	case "create":
		fs := flag.NewFlagSet("oob create", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		note := fs.String("note", "", "note")
		base := fs.String("base", "", "public base URL (overrides store)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *base != "" {
			o.BaseURL = *base
		}
		t, err := o.Create(ctx, *note)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(t.Compact())
	case "poll":
		if len(args) < 2 {
			return fmt.Errorf("oob poll requires id")
		}
		t, err := o.Poll(ctx, args[1])
		if err != nil {
			return err
		}
		// full compact with hit count
		c := t.Compact()
		if len(t.Hits) > 0 {
			c["last_hit"] = t.Hits[len(t.Hits)-1].At
			c["last_source"] = t.Hits[len(t.Hits)-1].Source
		}
		return json.NewEncoder(out).Encode(c)
	case "hit":
		fs := flag.NewFlagSet("oob hit", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		token := fs.String("token", "", "token string")
		payload := fs.String("payload", "", "payload")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return o.RecordHit(ctx, *token, oob.Hit{Payload: *payload, Source: "cli"})
	default:
		return fmt.Errorf("unknown oob command")
	}
}

func oobServe(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("oob serve", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	addr := fs.String("addr", "127.0.0.1:8765", "listen address")
	base := fs.String("base", "", "public base URL advertised in tokens")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_, _, _, _, o, closeFn, err := loadHuntRuntime()
	if err != nil {
		return err
	}
	defer closeFn()
	// Precompute base if fixed addr
	if *base == "" && !strings.HasSuffix(*addr, ":0") {
		host := *addr
		if strings.HasPrefix(host, ":") {
			host = "127.0.0.1" + host
		}
		*base = "http://" + host
	}
	srv := &oob.Server{Store: o, Addr: *addr, BaseURL: *base}
	_ = json.NewEncoder(out).Encode(map[string]any{
		"status": "starting", "addr": *addr, "base": *base,
		"hint": "ares oob create --base " + *base + "  # then pack run inject.ssrf --oob-id ...",
	})
	return srv.ListenAndServe(ctx)
}

func memoryCommand(args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("memory requires put|list")
	}
	cfgPath := activeConfigPath()
	c, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	store := memory.New(activeStoragePath(cfgPath, c))
	switch args[0] {
	case "put":
		fs := flag.NewFlagSet("memory put", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		kind := fs.String("kind", "note", "waf|tech|param|note|auth|host")
		key := fs.String("key", "", "key")
		value := fs.String("value", "", "value")
		asset := fs.String("asset", "", "optional asset")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *key == "" || *value == "" {
			return fmt.Errorf("--key and --value required")
		}
		f, err := store.Put(*kind, *key, *value, *asset)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(f)
	case "list":
		fs := flag.NewFlagSet("memory list", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		kind := fs.String("kind", "", "filter kind")
		limit := fs.Int("limit", 30, "limit")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		facts, err := store.List(*kind, *limit)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(memory.Compact(facts, *limit))
	default:
		return fmt.Errorf("unknown memory command")
	}
}

func harCommand(args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("har requires import")
	}
	if args[0] != "import" {
		return fmt.Errorf("har requires import --file path.har")
	}
	fs := flag.NewFlagSet("har import", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	file := fs.String("file", "", "HAR file path")
	limit := fs.Int("limit", 40, "max entries")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *file == "" {
		return fmt.Errorf("--file required")
	}
	entries, err := har.Load(*file, *limit)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"count":   len(entries),
		"entries": har.Compact(entries, *limit),
	})
}

func findingProve(ctx context.Context, args []string, out io.Writer) error {
	// ares finding prove <id> [--live]
	if len(args) < 1 {
		return fmt.Errorf("finding prove requires id")
	}
	fs := flag.NewFlagSet("finding prove", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	live := fs.Bool("live", true, "re-fire confirming experiment (default true)")
	_ = fs.Parse(args[1:])
	id := args[0]
	// allow: prove --live find_xxx  or prove find_xxx --live
	if strings.HasPrefix(id, "-") {
		id = fs.Arg(0)
	}
	if id == "" {
		return fmt.Errorf("finding prove requires id")
	}

	e, closeFn, err := loadEngine()
	if err != nil {
		return err
	}
	defer closeFn()
	lab, _, ex, _, _, close2, err := loadHuntRuntime()
	if err != nil {
		return err
	}
	defer close2()
	if sc, err := loadScopeForRate(); err == nil && sc > 0 {
		rate.SetGlobal(sc, 2)
	}

	if *live {
		res, err := conductor.ProveLive(ctx, e.DB, ex, lab, id)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(res)
	}

	// offline: challenge + proof checklist from stored tags only
	f, err := e.DB.GetFinding(ctx, id)
	if err != nil {
		return err
	}
	ch := validate.ChallengeFinding(f)
	proof := validate.EvaluateProof(f, nil)
	result := map[string]any{
		"id": f.ID, "challenge": ch, "live": false, "prove": "offline",
		"proof": proof, "next_actions": proof.NextActions,
	}
	if ch.Verdict == "reject" {
		validate.ApplyChallenge(&f, ch)
		f.UpdatedAt = time.Now().UTC()
		_ = e.DB.UpsertFinding(ctx, f)
		result["status"] = f.Status
	} else {
		validate.ApplyProofTags(&f, proof)
		f.Status = validate.StatusAfterProof(f.Status, proof)
		f.UpdatedAt = time.Now().UTC()
		_ = e.DB.UpsertFinding(ctx, f)
		result["status"] = f.Status
		result["hint"] = "use ares finding retest " + f.ID + " for live adversarial proof"
	}
	return json.NewEncoder(out).Encode(result)
}

func findingRetest(ctx context.Context, args []string, out io.Writer) error {
	// ares finding retest <id> — live prove + proof checklist (model intelligence loop)
	if len(args) < 1 {
		return fmt.Errorf("finding retest requires id")
	}
	fs := flag.NewFlagSet("finding retest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	_ = fs.Parse(args[1:])
	id := args[0]
	if strings.HasPrefix(id, "-") {
		id = fs.Arg(0)
	}
	if id == "" {
		return fmt.Errorf("finding retest requires id")
	}

	e, closeFn, err := loadEngine()
	if err != nil {
		return err
	}
	defer closeFn()
	lab, _, ex, _, _, close2, err := loadHuntRuntime()
	if err != nil {
		return err
	}
	defer close2()
	if sc, err := loadScopeForRate(); err == nil && sc > 0 {
		rate.SetGlobal(sc, 2)
	}

	res, err := conductor.RetestFinding(ctx, e.DB, ex, lab, id)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(res)
}

func loadScopeForRate() (float64, error) {
	cfgPath := activeConfigPath()
	c, err := config.Load(cfgPath)
	if err != nil {
		return 1.0, err
	}
	base := filepath.Dir(cfgPath)
	s, err := scope.Load(relativeTo(base, c.ScopeFile))
	if err != nil {
		return 1.0, err
	}
	if s.MaxRequestRate <= 0 {
		return 1.0, nil
	}
	return float64(s.MaxRequestRate), nil
}

// liveCommand: ares live redirect|cors|forms
func liveCommand(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("live requires redirect|cors|forms")
	}
	lab, _, ex, _, _, closeFn, err := loadHuntRuntime()
	if err != nil {
		return err
	}
	defer closeFn()
	_ = lab
	if sc, err := loadScopeForRate(); err == nil && sc > 0 {
		rate.SetGlobal(sc, 2)
	}
	switch args[0] {
	case "redirect":
		fs := flag.NewFlagSet("live redirect", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		target := fs.String("target", "", "url")
		param := fs.String("param", "returnUri", "redirect param")
		identity := fs.String("identity", "", "optional identity")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *target == "" {
			return fmt.Errorf("--target required")
		}
		dec, fr, err := validate.LiveRedirect(ctx, ex, *target, *param, *identity)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(validate.CompactLive(dec, map[string]any{"follow": fr}))
	case "cors":
		fs := flag.NewFlagSet("live cors", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		target := fs.String("target", "", "url")
		origin := fs.String("origin", "https://evil.ares-prove.example", "attacker origin")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *target == "" {
			return fmt.Errorf("--target required")
		}
		dec := validate.LiveCORS(ctx, ex, *target, *origin)
		return json.NewEncoder(out).Encode(validate.CompactLive(dec, map[string]any{
			"explain": validate.ExplainCORS(dec),
		}))
	case "forms":
		fs := flag.NewFlagSet("live forms", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		target := fs.String("target", "", "url")
		identity := fs.String("identity", "", "optional")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *target == "" {
			return fmt.Errorf("--target required")
		}
		cap, err := ex.Capture(ctx, "GET", *target, "", map[string]string{}, *identity)
		if err != nil {
			return err
		}
		forms := form.Parse(cap.BodyPreview)
		// body preview may truncate — still useful
		return json.NewEncoder(out).Encode(map[string]any{
			"exchange": cap.Compact(),
			"forms":    form.Compact(forms, 15),
			"n":        len(forms),
		})
	default:
		return fmt.Errorf("unknown live command")
	}
}
