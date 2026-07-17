# Autonomous assessments

The primary agent contract is one durable object, not a chain of shell commands:

```bash
ares assessment start --target https://app.example.com \
  --api ./openapi.yaml --har ./authenticated.har --source ./src \
  --identity-a user-a --identity-b user-b \
  --workers 6 --max-tasks 500 --max-hypotheses 120 \
  --frontier 24 --navigation-frontier 12 --pack-payloads 8 --max-pivots 3 --stagnation-window 3 \
  --duration 60m --fresh --heartbeat 30s
```

The target must be allowed by the active scope. The active policy determines which risk classes can execute; authorized active profiles retain the complete pack set.

## Runtime flow

1. Learn from the initial target and optional source, API, HAR, and identity context.
2. Map live links, forms, routes, hosts, parameters, and authentication boundaries.
3. Form persistent attack hypotheses from live, documentation, JavaScript, source, DNS, protocol, and asynchronous signals.
4. Rank pivots by expected impact, confidence, novelty, cost, and negative coverage.
5. Execute missions concurrently through a durable leased queue and reallocate budget after repeated no-signal attempts.
6. Link candidate findings into the attack graph.
7. Run a separate impact-specific proof task and keep failed proof distinct from validated impact.
8. Produce status capsules and a self-contained Markdown report explaining hypotheses, rejected paths, and coverage.

Assessments survive process interruption. `resume` reclaims expired leases and continues queued work; deduplication prevents replaying identical missions.

Passive discovery is staged: ARES persists the complete asset set, selects a bounded and role-diverse ranked frontier, probes liveness, and only then creates browser work. Page links pass through a second ranked navigation frontier, while attack work is admitted only for observed request semantics and an engagement policy that permits intrusive packs. Operation, browser, attack, research, and validation capacity are separated so bulk reconnaissance cannot starve proof. At the total ceiling, a higher-value hypothesis or proof task may evict a never-started lower-value queued task.

```bash
ares assessment list
ares assessment status assess_... --events 8
ares assessment status assess_... --after 123 --events 8
ares assessment research assess_...
ares assessment resume assess_...
ares assessment steer assess_... --target https://app.example.com/new-surface
ares assessment report assess_... --out report.md
ares assessment cancel assess_...
```

The top-level `ares status` includes autonomous assessment queues as well as the focused hunt queue. Use `assessment research` for full hypothesis evidence; the normal status path deliberately stays compact.

## MCP

The same lifecycle is available as `ares.assessment.start`, `.status`, `.run`, `.steer`, `.cancel`, and `.report`. `start` runs to queue closure by default; pass `detach: true` when another agent turn will resume it.

## Browser provider

The built-in provider is a guarded, session-aware HTTP explorer. It extracts links, forms, and authentication boundaries without an external browser dependency. The interface is intentionally replaceable so a JavaScript-capable CDP provider can be added without changing persistence, planning, proof, or reporting.

## Benchmarking

Use owned or intentionally vulnerable labs and record the expected finding title fragment:

```yaml
version: 1
cases:
  - id: local-xss
    target: http://127.0.0.1:8080/search?q=ares
    expected: xss
```

Cases may also require an expected hypothesis kind, pivot, minimum coverage, false-positive ceiling, and task budget. Run with `ares benchmark run --manifest manifest.yaml`. The JSON report includes solve rate, proof-ready findings, precision, false positives, pivots, coverage, efficiency, time-to-first-finding, and a weighted autonomy score. A system is not demonstrated better than another until the same authorized corpus, time budget, identities, and success criteria are used for both.
