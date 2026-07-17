# Changelog

All notable changes to ARES are recorded here.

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
