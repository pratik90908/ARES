# Implementation plan

## Phase 1 — foundation

- Define domain records, operation contracts, configuration, scope and policy engines.
- Add SQLite migrations, artifact storage, run receipts, and structured stderr logging.
- Record architectural decisions.

## Phase 2 — complete vertical slice

- Implement adapter registry/capability resolver and Subfinder adapter.
- Implement a direct-exec local runner with cancellation, timeout, isolated working directory, and separated output.
- Implement `surface.discover`, raw evidence retention, normalized assets, caching, and compact capsules.
- Exercise the path with a deterministic fake executable and no network.

## Phase 3 — interfaces

- Add the human CLI commands needed by the slice and project initialization.
- Add MCP initialize/list-tools/call-tool plus compact resources.
- Add doctor and stable exit codes.

## Phase 4 — breadth

- Add remaining adapters only with health, argv, parser, and fixture tests.
- Add DAG persistence/resume, reports, execution replay/diff, and metrics.
- Add Docker and SSH runners after their isolation and trust behavior can be tested.

## Phase 5 — autonomous runtime (implemented in 0.9)

- Persist assessments, dynamic tasks, events, leases, retries, and finding provenance.
- Fan recon, source, OpenAPI, HAR, and live-browser observations into fitted missions.
- Run bounded parallel workers with crash recovery and renewable leases.
- Separate attack execution from proof, and link both into the attack graph.
- Expose first-class assessment lifecycle through CLI and MCP.
- Generate portfolio reports and repeatable authorized-lab benchmark results.

## Phase 6 — hypothesis-driven research loop (implemented)

- Persist ranked attack hypotheses, proof plans, negative coverage, and source/deployment correlations.
- Pivot across live pages, documentation, JavaScript, local source, DNS, protocol, and asynchronous ingress signals.
- Reallocate queue priority after repeated no-signal attempts and restore research checkpoints on resume.
- Expose research reasoning through CLI, MCP, status, reports, and yield-oriented benchmark metrics.

## Next evidence-driven work

- Add a JavaScript/CDP browser implementation behind the existing browser interface.
- Add distributed worker ownership and remote execution isolation.
- Grow versioned benchmarks for authenticated multi-user and chained attack paths.
- Expand the maintained benchmark corpus with authenticated, asynchronous, and source-visible labs.

## Definition of done for each adapter

An adapter is usable only when health detection, supported-version behavior, validated deterministic arguments, structured parsing, evidence handling, secret redaction, and explicit failure classification are covered by tests.
