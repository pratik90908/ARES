# ARES architecture

ARES is a local-first autonomous assessment and execution runtime. Models can start, steer, resume, and inspect an assessment while ARES owns durable coordination and evidence.

```text
CLI / MCP
    | assessment brief + optional API/HAR/source/identities
Assessment runtime -> durable queue -> atomic lease -> parallel workers
    |                                      |
learn/map -> hypothesis graph         operation/browser/pack/source
    |                                      |
value-ranked pivots <- coverage <- observations <- scope + policy gate
    |                                      |
candidate finding -> independent proof task -> report + evidence
```

## Trust boundaries

Agent input, workflow files, target content, adapter output, and external tools are untrusted. Inputs are parsed into closed Go types. Adapters construct direct argument arrays; runners do not invoke a shell. Target scope is evaluated when planning and immediately before execution. Raw output is evidence, never instructions, and never enters an agent response without parsing, ranking, limiting, and redaction.

## Core packages

- `operation`: stable semantic operation definitions and typed request/result envelopes.
- `scope`: canonical target matching for domains, IP/CIDR, URLs, paths, ports, exclusions, and expiry.
- `policy`: risk, approval, operation, tool, concurrency, and runtime decisions.
- `tool`: adapters, health checks, registry, and capability resolution.
- `runner`: context-aware process execution without a shell.
- `artifact`: SHA-256 content-addressed evidence storage.
- `database`: migrations and run/evidence metadata.
- `engine`: the orchestration boundary and execution-time safety gate.
- `guard`: the shared request authorization and concurrency gate used by exchange, browser, packs, and proof.
- `assessment`: durable learn-map-coordinate-attack-proof runtime and fitted mission planner.
- `research`: deterministic hypothesis generation, proof plans, negative-result memory, and value scoring across live, documentation, JavaScript, source, DNS, protocol, and asynchronous surfaces.
- `conductor`: focused mission execution and proof machinery reused by autonomous workers.
- `graph`: program-agnostic asset, endpoint, parameter, and finding relationships.
- `benchmark`: repeatable authorized-lab manifests and solve-rate reports.
- `agent/mcp`: JSON-RPC/MCP stdio transport; protocol output is isolated from logs.

## Initial vertical slice

`surface.discover` requests `surface.discovery.passive`. The resolver selects Subfinder (or a deterministic fake adapter in tests), scope and policy approve the plan, the local runner executes a direct argv vector, stdout/stderr become immutable artifacts, the adapter parses domain records, and the engine returns a bounded context capsule with evidence handles.

## Persistence

SQLite stores indexed metadata and normalized records. Large bytes live below `.ares/artifacts/sha256/<prefix>/<hash>`. Runs record sanitized arguments, hashes, timing, scope decision, status, exit code, and classified errors. Database changes use ordered embedded SQL migrations.

## Cache

Cache keys hash canonical JSON containing operation, canonical target, relevant parameters, adapter/tool versions, scope and policy hashes, and optional workflow/auth-context identifiers. Secrets are represented only by caller-provided opaque context IDs.

## Durable assessments

Assessments, tasks, events, hypotheses, coverage, and finding links are stored in SQLite. Workers claim tasks in a transaction, heartbeat their leases during long missions, and release or retry tasks explicitly. Expired leases are requeued until their attempt budget is exhausted. Task and hypothesis deduplication plus assessment-level budgets close runaway fanout.

The runtime ingests URLs from live observations, forms, HAR traffic, OpenAPI paths, documentation, JavaScript, and source routes. Each result updates a persistent coverage ledger and may create a scored attack hypothesis. High-value pivots preempt repetitive generic spray; repeated no-signal techniques are marked exhausted and their remaining queue budget is reallocated. Scope is checked before enqueue and again at execution. Pack results never self-validate: a finding is linked to the assessment and queued for a separate proof pass.

Source correlation is local and bounded. When `--source` is supplied, live route and trust-boundary markers are matched to source files and paths, then correlated routes are mapped back to the assessed deployment. Each hypothesis stores its rationale, evidence signals, next actions, and an impact-specific minimum proof plan. These checkpoints survive interruption and are restored on resume.

`Browser` is an interface. The built-in provider performs session-aware guarded HTTP exploration and form/link extraction; a future CDP provider can add JavaScript rendering without changing orchestration.

## Focused workflows

Workflows are declarative DAGs for fixed, inspectable sequences. Assessments are the dynamic path: observations create new mapped work until durable queue closure. Both reuse the same engine and engagement controls.
