# Changelog

All notable changes to ARES are recorded here.

## Unreleased

### Agent-first engagement bootstrap

- Added `ares engage init`, `ares engage use`, and `ares engage current` for
  isolated engagement creation and durable cross-shell activation on macOS,
  Linux, and Windows.
- CLI agents can now turn an authoritative program URL or authorized target
  into a validated local scope and begin work without requiring the operator
  to create directories or export `ARES_CONFIG`.
- Updated the agent contract, playbook, kickoff prompt, and front-page
  quickstart to resolve official rules first, default to safe policy, never
  infer scope from a brand name, and ask one concise question only when an
  authoritative scope cannot be established.
- `ares scope validate`, `doctor`, and normal commands now follow the persisted
  active engagement when no explicit environment override is present.
- `ares engage current --json` now exposes effective risk capabilities and
  runtime limits so agents execute policy-allowed intrusive work without
  repeatedly asking for permission; destructive and out-of-scope operations
  remain denied.
- Autonomous assessment planning now evaluates the complete policy decision,
  including approval requirements, instead of enqueueing intrusive missions
  that the request gate will later reject.

## 1.0.0 — 2026-07-17

First stable release of the ARES cross-platform autonomous bug bounty hunter.

### Highlights

- Native static binaries for macOS, Linux, and Windows on `amd64` and `arm64`.
- Smart Chromium-family browser observation with isolated identities, request
  provenance, resource classification, and context-preserving replay of
  complete read interactions.
- Durable assessments, attack graph, sessions, workflows, evidence storage,
  findings, CLI, and MCP interfaces.
- Multi-class hunt packs covering authorization, authentication, injection,
  server-side paths, GraphQL, WebSockets, races, CORS, forms, and redirects.
- Scientific lineage linking observations, hypotheses, experiments, runs,
  claims, independent proofs, and findings.
- Runtime enforcement for scope, policy, rate, concurrency, approvals, and
  evidence retention.
- Local golden benchmarks with planted vulnerabilities and healthy controls
  for authorization, injection, controlled execution, and passive-only runs.
- Cross-platform install scripts, deterministic release packaging, checksums,
  and GitHub Actions verification.

### Known boundaries

- Only browser navigation is executable in the bounded Action DSL today;
  multi-step Click, Type, Submit, and workflow planning remain roadmap work.
- Authenticated authorization testing requires genuine isolated accounts or
  sessions supplied under the engagement rules.
- `subfinder` and `httpx` are optional external adapters and must be installed
  separately or with the opt-in installer flag.
- Candidates still require concrete impact and independent proof before they
  are ready for human reporting.
