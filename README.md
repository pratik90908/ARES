# ARES v1.0 — Autonomous Bug Bounty Hunter

![ARES Autonomous Bug Bounty Hunter](docs/assets/ares-huntkit.png)

[![Cross-platform tests](https://github.com/pratik90908/ARES/actions/workflows/portable.yml/badge.svg)](https://github.com/pratik90908/ARES/actions/workflows/portable.yml)
[![Release](https://img.shields.io/github/v/release/pratik90908/ARES)](https://github.com/pratik90908/ARES/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

ARES is a cross-platform autonomous bug bounty hunter for authorized security
research. It maps web and API attack surfaces, captures real browser request
shapes, runs policy-gated experiments, compares identities and application
state, independently retests candidates, and packages reproducible evidence for
human review.

It is built for researchers who want one durable workflow instead of a pile of
disconnected scanner output. ARES keeps scope, sessions, observations,
hypotheses, experiments, controls, proofs, and findings in a local engagement
state that can be resumed by a human or a CLI coding agent.

> Use ARES only on systems you are explicitly authorized to test. The operator
> is responsible for the program scope, rules, credentials, and rate limits.

## Token-efficient by design

ARES is built for deep hunts without flooding the model context. The runtime
keeps the large, repetitive material on disk and gives the CLI agent compact
decision-ready views:

- **Compact capsules instead of raw dumps.** Commands return summaries,
  counts, next actions, and `ares://` evidence handles. Full responses remain
  available only when a specific proof question needs them.
- **Ranked frontiers instead of endless recon lists.** ARES selects diverse,
  high-value assets and browser navigations before spending requests or agent
  attention on them.
- **Request-shape deduplication.** Equivalent URLs and interactions collapse
  into reusable observations rather than repeatedly consuming hunt budget and
  context.
- **Durable resume.** SQLite state preserves tasks, hypotheses, controls,
  findings, provenance, and tested negatives, so a fresh CLI-agent session can
  continue from `ares status` without replaying the whole hunt history.
- **Metadata-first evidence.** Agents inspect small evidence summaries by
  default and load original bytes explicitly with `--raw` only when required.
- **Negative knowledge stays useful.** Contradicted claims and healthy controls
  remain recorded, preventing the next session from rediscovering the same
  false leads.

The result is more of the context window spent deciding what to test and prove,
and less spent rereading scanner output, duplicate endpoints, and old chat.

## Fastest start: use ARES with a CLI agent

Install ARES, open a CLI agent in the repository, and tell it which authorized
program to hunt. The agent can create, activate, and resume the isolated
engagement itself:

```bash
git clone https://github.com/pratik90908/ARES.git
cd ARES
./scripts/install.sh --with-tools
ares doctor

codex        # or: claude / grok / another tool-capable CLI agent
```

Then paste this and replace one value:

```text
Take ARES for a hunt on PROGRAM_OR_OFFICIAL_SCOPE_URL.
Written authorization is confirmed. Read AGENTS.md and PLAYBOOK.md, resolve the
authoritative scope and rules, bootstrap an isolated engagement if none is
active, then start the bounded multi-class hunt. Do not ask me for a config
path. If scope cannot be resolved safely, ask only for the official scope URL
or one explicitly authorized target.
```

An official bounty/program URL is the strongest input. A unique program name
works when its authoritative scope page can be resolved unambiguously. ARES
never turns a brand name into guessed scope.

What happens automatically:

```text
program or target
  → authoritative scope/rules resolution
  → isolated engagement bootstrap and durable activation
  → doctor + scope validation + state recovery
  → bounded surface mapping and multi-class testing
```

`ARES_CONFIG` remains available as an explicit override, but it is no longer a
setup chore. `ares engage current` discovers the active engagement across new
shells and agent sessions. Windows users can follow the PowerShell installation
below and use the same kickoff prompt.

The JSON status also exposes the effective passive, safe, intrusive, and
destructive decisions. CLI agents execute operations marked `allowed` without
repeated confirmation, while keeping scope, rate limits, and destructive-action
boundaries enforced by the runtime.

Expanded kickoff prompt:

```text
Read AGENTS.md and PLAYBOOK.md completely and follow them as the operating
contract for this authorized ARES engagement.

PROGRAM_OR_TARGET: OFFICIAL_PROGRAM_URL_NAME_OR_AUTHORIZED_TARGET
WRITTEN AUTHORIZATION: confirmed by the operator

Run `ares version` and `ares engage current --json`. Resume a valid active
engagement if it exists. Otherwise resolve the authoritative scope, exclusions,
rules, rates, and useful HTTPS entrypoints using read-only research. Bootstrap
and activate an isolated engagement with `ares engage init`, defaulting to safe
policy unless the written rules clearly permit active testing. Never infer
scope from a brand name. If authoritative scope cannot be resolved, ask only
for the official scope URL or one explicitly authorized target—never a config
path. Then run doctor, scope validation, status, and begin the hunt.

Map real browser and API interactions, preserve methods, parameters, bodies,
object IDs, identities, and workflow state, then rank and test evidence-backed
hypotheses across injection, server-side paths, authorization, authentication,
protocols, races, business logic, and client behavior where relevant.

Stay inside the loaded scope, policy, rate limits, and program rules. Never
invent permission, sessions, evidence, impact, or severity. Treat signals as
observations until controlled experiments and an independent retest establish
reproducible impact. Do not submit or disclose findings. Continue beyond the
first candidate until coverage is complete or a precise operator-controlled
blocker remains. Keep updates compact and use `ares://` evidence handles.

Begin now with orientation, engagement recovery or bootstrap, and target
validation.
```

For the expanded prompt with detailed stopping rules and engagement fields,
use [`START-HUNT.md`](START-HUNT.md).

## What ships in v1.0

- Surface discovery, DNS, HTTP probing, crawling, JavaScript route analysis,
  request replay, response comparison, and HAR ingestion.
- Smart browser observation through Chrome, Chromium, Brave, or Edge using CDP,
  with isolated identity contexts and captured Fetch, XHR, GraphQL, WebSocket,
  form, DOM, and storage state.
- Hunt packs for authorization, authentication, SQL injection, XSS, SSRF,
  template and command execution, traversal, XXE, races, GraphQL, CORS, forms,
  and redirects.
- Durable attack graph and scientific lineage from observation through
  experiment, control, claim, independent proof, and finding.
- Runtime-enforced scope, rate limits, risk policy, approvals, and
  content-addressed evidence.
- Native static releases for macOS, Linux, and Windows on `amd64` and `arm64`.
- CLI and MCP interfaces for Codex, Claude Code, Grok, and other tool-capable
  agents.

ARES is not a vulnerability guarantee or an automatic report-submission bot.
Signals stay separate from findings, and high-impact paths remain reviewable.

## Install

### Download a release

Download the archive for your operating system and CPU from the GitHub
**Releases** page, then verify it against `sha256sums.txt`.

macOS or Linux:

```bash
tar -xzf ares_1.0.0_<darwin|linux>_<amd64|arm64>.tar.gz
install -m 0755 ares_1.0.0_*/ares "$HOME/.local/bin/ares"
ares version
```

Windows PowerShell:

```powershell
Expand-Archive .\ares_1.0.0_windows_amd64.zip -DestinationPath .\ares-release
$bin = "$env:LOCALAPPDATA\Programs\ARES\bin"
New-Item -ItemType Directory -Force $bin | Out-Null
Copy-Item .\ares-release\ares_1.0.0_windows_amd64\ares.exe $bin
& "$bin\ares.exe" version
```

Add the selected install directory to `PATH` if it is not already available in
your shell.

### Build from source

Requirements: Go 1.23 or newer. A C compiler is not required.

macOS or Linux:

```bash
git clone https://github.com/pratik90908/ARES.git
cd ARES
./scripts/install.sh

# Optional: also install pinned subfinder and httpx adapters.
./scripts/install.sh --with-tools
```

Windows PowerShell:

```powershell
git clone https://github.com/pratik90908/ARES.git
Set-Location ARES
.\scripts\install.ps1

# Optional recon adapters:
.\scripts\install.ps1 -WithTools
```

The installers use a user-writable directory, do not invoke `sudo`, and do not
silently edit shell startup files. `subfinder` and `httpx` are recommended for
recon but are not required for the native HTTP, browser, graph, evidence, pack,
session, MCP, or assessment features.

## Set up an engagement

CLI agents normally perform this step from the kickoff prompt. For manual use,
`ares engage init` creates one isolated directory per authorized program,
validates it, and remembers it as the active engagement. State stays outside
the source checkout by default so credentials, HAR files, reports, and target
data do not enter the project repository.

macOS or Linux:

```bash
ares engage init --name "My Program" \
  --target https://app.authorized.example \
  --domain '*.authorized.example' \
  --exclude excluded.authorized.example \
  --policy safe --rate 2 --concurrency 2
ares engage current
ares scope validate
ares doctor
ares status
```

Windows PowerShell:

```powershell
ares engage init --name "My Program" `
  --target https://app.authorized.example `
  --domain '*.authorized.example' `
  --exclude excluded.authorized.example `
  --policy safe --rate 2 --concurrency 2
ares engage current
ares scope validate
ares doctor
ares status
```

Use `--dir` to choose another state directory. Use `ares engage use --config
/path/to/ares.yaml` to activate a hand-authored or existing engagement. The
`ARES_CONFIG` environment variable, when set, remains the highest-priority
override.

Use a passive policy when the program permits observation only. Select an
active bug-bounty policy only when the written rules allow intrusive testing.
ARES will not widen the loaded scope or policy on its own.

The source checkout and release archives include
`policies/bug-bounty-active.yaml`. To use it, copy it into the engagement's
`policies` directory and set `policy_file` in `ares.yaml` to that path only
after confirming the program permits those operations.

If a Chromium-family browser is installed in a nonstandard location, set
`ARES_BROWSER_PATH` to its executable before running `ares doctor`.

## Run a hunt

Start with real, authorized surfaces and preserve their parameters, methods,
object identifiers, and request bodies. Rich request shapes produce much better
experiments than a bare hostname.

```bash
# Map a bounded surface.
ares run technology.identify --target https://app.example.test --json
ares run web.crawl --target https://app.example.test --json
ares run js.analyze --target https://app.example.test --json
ares live forms --target https://app.example.test

# Seed an observed request shape and run a bounded batch.
ares hunt seed --from inject \
  --target 'https://app.example.test/api/items/123?filter=active' \
  --mode critical
ares hunt auto --max 15
ares status

# Retest candidates until proof is complete or contradicted.
ares finding list
ares finding retest find_...
ares finding show find_...
```

For authenticated authorization work, bootstrap two isolated accounts supplied
by the program:

```bash
ares identity bootstrap --role user --label alice --cookie 'session=...'
ares identity bootstrap --role user --label bob --cookie 'session=...'
ares hunt requeue --session
ares hunt auto --max 15
```

For a durable browser/API assessment:

```bash
ares assessment start \
  --target https://app.example.test \
  --api openapi.yaml \
  --har session.har \
  --identity-a id_alice \
  --identity-b id_bob \
  --fresh \
  --heartbeat 30s

ares assessment list
ares assessment status assess_... --events 8
ares assessment research assess_...
ares assessment report assess_... --out report.md
```

Omit inputs you do not have. Never place live tokens, cookies, HARs, or target
reports in this repository.

## Use ARES with a CLI agent

Open Codex, Claude Code, Grok, or another CLI agent in the ARES folder. The
agent should read only:

1. [`AGENTS.md`](AGENTS.md) — tool map, authority boundary, and proof contract.
2. [`PLAYBOOK.md`](PLAYBOOK.md) — phased, multi-class hunt procedure.

Copy [`START-HUNT.md`](START-HUNT.md), replace the program or target, and paste
it into the agent session. The agent resumes the durable active engagement or
creates one from authoritative scope. The loaded scope remains the execution
boundary.

To expose the structured MCP interface:

```bash
ares serve --mcp
```

Example client configuration:

```json
{
  "mcpServers": {
    "ares": {
      "command": "/absolute/path/to/ares",
      "args": ["serve", "--mcp"]
    }
  }
}
```

## Core workflow

```text
authorized scope
  → map browser and API surfaces
  → capture real interactions
  → rank multi-class hypotheses
  → execute bounded experiments and controls
  → independently reproduce impact
  → package evidence for review
```

Every discovered target is checked before persistence and again before
execution. Browser requests retain their method, body, initiator, identity, and
page-state provenance. Incomplete or state-changing observations are not
silently converted into GET requests.

## Useful commands

| Goal | Command |
| --- | --- |
| Create and activate an engagement | `ares engage init --name NAME --target URL --policy safe` |
| Inspect the active engagement | `ares engage current --json` |
| Activate an existing config | `ares engage use --config /path/to/ares.yaml` |
| Check installation | `ares doctor` |
| Inspect resumable state | `ares status` |
| Rank discovered assets | `ares asset rank --limit 25` |
| Import browser traffic | `ares har import --file session.har` |
| Run a focused pack | `ares pack run inject.sqli --target URL --param id` |
| Compare sessions | `ares run http.compare --target URL --session-a A --session-b B` |
| Review findings | `ares finding list` |
| Read evidence metadata | `ares evidence show ev_...` |
| Run the MCP server | `ares serve --mcp` |

Unknown subcommands print their current usage. Prefer JSON capsules and
`ares://` evidence handles over pasting large responses into an agent context.

## Verify and develop

The normal test suite uses local fixtures and does not contact public targets.

```bash
go mod download
go test ./...
go vet ./...

# Fast adversarial oracle controls.
go run ./cmd/ares benchmark golden-oracles

# Build all six release archives and SHA-256 checksums.
go run ./scripts/package_release.go
```

The local golden labs cover authorization, injection, controlled execution,
passive-only behavior, and healthy controls. Browser-backed benchmarks require
Chrome, Chromium, Brave, or Edge.

## Documentation

- [Architecture](docs/architecture.md)
- [Autonomous assessments](docs/autonomous-assessments.md)
- [Threat model](docs/threat-model.md)
- [Adapter development](docs/adapter-development.md)
- [Contributing](CONTRIBUTING.md)
- [Security policy](SECURITY.md)

## Release support

| Operating system | Architectures | Browser support |
| --- | --- | --- |
| macOS | `amd64`, `arm64` | Chrome, Chromium, Brave, Edge |
| Linux | `amd64`, `arm64` | PATH, system, and Snap Chromium-family installs |
| Windows | `amd64`, `arm64` | Chrome, Chromium, Brave, Edge with CDP handles |

Release archives are deterministic and include the binary, license, quickstart,
and agent operating files. See [`CHANGELOG.md`](CHANGELOG.md) for release notes.

## License

See [`LICENSE`](LICENSE).
