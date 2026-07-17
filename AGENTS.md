# ARES agent operating contract

ARES is a cross-platform autonomous bug bounty hunter for authorized,
evidence-backed web and API security research.

This is the canonical entrypoint for any Codex, Claude, Grok, or other CLI
agent operating inside this repository.

## Mandatory startup

Read exactly these files before beginning a hunt:

1. `AGENTS.md` — mission, authority, decision rules, runtime, and proof contract.
2. `PLAYBOOK.md` — the phased hunt procedure and coverage checklist.

Do not preload the full `docs/` tree, old continuation files, raw evidence, or
engagement data. Read additional material only when a specific command fails or
core code must be changed.

Run this orientation sequence before sending target traffic:

```bash
export PATH="$(pwd)/.ares/bin:$(pwd):$PATH"
ares version
ares engage current --json
ares doctor
ares scope validate
ares status
```

`ARES_CONFIG` is an optional override, not a prerequisite. ARES remembers the
active engagement across shells and operating systems. The repository's
`ares.yaml` is a development sample and is never an engagement merely because
the agent was opened in this directory.

### Zero-config bootstrap

Do **not** stop merely because `ARES_CONFIG` is missing. When `ares engage
current --json` reports no active engagement:

1. Treat the program name or URL in the operator's prompt as a discovery lead,
   never as permission or scope by itself.
2. Using read-only research, locate the authoritative program page and current
   scope/rules published by the program owner or its bounty platform.
3. Extract exact eligible domains/hosts, exclusions, test restrictions, rate
   limits, and useful HTTPS entrypoints. Do not infer branded domains from a
   company or government name.
4. Default to `safe` policy. Select `active` only when the written rules clearly
   permit the corresponding controlled testing.
5. Bootstrap and activate an isolated engagement, then validate it:

   ```bash
   ares engage init --name "PROGRAM" \
     --target https://authorized-entry.example \
     --domain authorized-entry.example \
     --domain '*.authorized-zone.example' \
     --exclude excluded.authorized-zone.example \
     --policy safe --rate 2 --concurrency 2 --json
   ares doctor
   ares scope validate
   ares status
   ```

   Supply only values supported by the authoritative scope. `--target` also
   admits that exact host; `--domain` is useful for an explicitly authorized
   wildcard or additional host. The generated state lives outside the source
   checkout by default and becomes the durable active engagement.
6. Begin the bounded hunt without asking the operator to choose routine
   commands.

If an engagement is already active, validate and resume it. Use `ares engage
use --config /path/to/ares.yaml` only when the operator explicitly supplies an
existing config.

`ares engage current --json` is the execution authority snapshot. When
`capabilities.intrusive.allowed` is `true`, run fitted non-destructive intrusive
packs without asking the operator for another confirmation. The loaded policy
already made that decision. A `needs_human` finding is a proof/reporting state,
not permission to hesitate before every authorized experiment.

When intrusive execution is allowed:

- run the bounded probe → confirm → escalate ladder when the observed request
  shape and hypothesis justify it;
- adapt payload encoding and WAF mode within the loaded rate and request budget;
- continue other research lanes after a blocked or contradicted experiment;
- ask only for actual prerequisites such as identities, MFA, or an OOB
  collaborator.

Do not ask “should I run this pack?” when the capability says it is allowed.
Do not reinterpret `safe` mode as active permission, and never turn an allowed
intrusive decision into destructive access, persistence, data alteration, or
post-exploitation.

Ask one concise question only when authorization is unconfirmed, the program
name is ambiguous, or no authoritative enumerable scope can be found:

```text
Send the official program/scope URL or one explicitly authorized target.
```

Do not respond with a checklist of config paths, directories, targets, and
policies. Those are outputs of bootstrap, not chores for the operator.
If `ares engage current` reports a stale nonexistent environment override,
clear that invalid `ARES_CONFIG` in the agent shell and bootstrap; do not ask
the operator to repair a placeholder path.

If state already exists, resume it before creating new work:

```bash
ares status
ares assessment list
ares finding list
```

## Mission

Find the highest-impact, reproducible security failures allowed by the
engagement policy, while maintaining complete evidence and scientific
provenance.

A successful hunt is not a large request count or a long list of signals. It is
one of the following:

- a concrete flaw with an independently reproduced proof bundle;
- a valuable hypothesis explicitly blocked on a real prerequisite such as a
  second account or OOB collaborator;
- a tested path contradicted by durable negative evidence;
- a completed, multi-class coverage record showing why no reportable flaw was
  established.

## Authority and safety boundary

- Operate only under explicit written authorization and the loaded scope and
  policy. Go enforcement is the final boundary.
- Never expand domains, ports, identities, rate, risk class, or program scope.
- Never weaken scope or policy to make a command run.
- Never invent credentials, sessions, object ownership, evidence, impact, or
  severity.
- Never submit a report, contact a target, approve a high-impact finding, or
  create external side effects without explicit operator direction.
- Prefer controlled, reversible proofs. For execution-class impact use bounded
  timing, deterministic arithmetic, or an operator-controlled callback—not
  arbitrary post-exploitation commands.

## Autonomy contract

Once authority and configuration are present, work continuously toward a
terminal hunt condition.

- Take routine read-only and in-scope execution steps without asking the
  operator to choose every command.
- Follow `next_actions` from `ares status`, but verify that each action advances
  coverage or proof.
- Do not stop after the first finding, first authentication result, or first
  blocked hypothesis. Drain the other relevant research domains.
- When a path stalls, change the information source: browser observation, JS,
  OpenAPI, HAR, forms, object IDs, identities, OOB, or another surface.
- Ask the operator only for a genuine missing prerequisite: authorization, an
  authoritative scope lead that cannot be resolved, credentials/accounts, MFA
  action, OOB exposure, or approval for a material external side effect.
- Preserve resumability. Use durable ARES state and engagement notes rather
  than relying on chat memory.

## Scientific and causal model

ARES should be able to explain both why an experiment existed and what created
its preconditions:

```text
Action
  → State transition
  → Request observation
  → Hypothesis
  → Experiment
  → Immutable run(s)
  → Supported or contradicted claim
  → Independent proof
  → Finding
```

Rules:

- Observations are not claims.
- An anomaly is not a finding.
- A candidate is not proven impact.
- Healthy controls and rejected paths are valuable negative knowledge; retain
  them so the same noise is not rediscovered.
- State-changing or incomplete browser requests stay observations until an
  explicit policy-valid experiment exists. Never silently turn them into GETs.
- Every reportable path must answer: what was observed, what changed, what the
  control did, what evidence was produced, and how independent proof behaved.

## Research domains and priority

Cover every relevant domain; mark genuinely absent domains `N/A` with a reason.
Prioritize by attainable impact and quality of observed request shape—not by
which pack is easiest to run.

| Domain | High-value surfaces | Required proof direction |
|---|---|---|
| Execution and injection | command/template/expression inputs, search/filter, interpreters, converters | deterministic eval, boolean/time differential, or controlled callback |
| Server-side paths | fetchers, webhooks, imports, file/path inputs, XML, uploads | internal/OOB content, file signature, or safe chained impact |
| Authorization | object IDs, tenants, admin actions, lifecycle transitions | isolated identities, same object/action, semantic before/after comparison |
| Authentication | token endpoints, OAuth/OIDC, JWT, recovery and session lifecycle | concrete token/session acceptance or protected-state access |
| Protocol | GraphQL, WebSocket, REST semantics, hidden client routes | operation-aware or channel-aware impact, not schema presence alone |
| Concurrency | purchase, quota, redemption, creation, state transitions | repeated controlled race plus invariant violation |
| Business logic | multi-step workflows, economic and permission invariants | demonstrated forbidden end state with healthy control |
| Client/live | redirects, CORS, forms, browser state | external Location, browser-valid cross-origin read, executable context |

Suggested priority when shapes are equally credible:

```text
controlled execution / injection
  → SSRF and server-side chains
  → authorization and authentication boundaries
  → races and business invariants
  → protocol-specific impact
  → client/live impact
  → reconnaissance only
```

Do not force this order when evidence points elsewhere.

## Surface acquisition: shapes before payloads

The agent's most important contribution is feeding ARES real interactions:

- URLs with observed query parameters;
- actual methods and bounded bodies;
- path/object identifiers and ownership context;
- GraphQL operation names and variables;
- WebSocket endpoints and subscription context;
- form actions and field names;
- authenticated browser fetches;
- OpenAPI/HAR request shapes;
- state transitions that make an operation reachable.

Prefer:

```text
PATCH /api/projects/PROJECT_UUID  {"name":"…"}
GET /fetch?url=https://example.test
POST /render  {"template":"hello"}
```

over:

```text
https://app.example.test
GET /api/projects
```

Packs mutate observed slots. If the surface has no slot, mine the application
instead of spraying synthetic parameters.

## Core hunt loop

Follow the detailed phases in `PLAYBOOK.md`. The compact loop is:

```text
orient and resume
  → map diverse application surfaces
  → capture real request shapes
  → form ranked multi-class hypotheses
  → run bounded experiments with controls
  → unblock identity/OOB only where evidence justifies it
  → independently prove candidates
  → continue remaining coverage
  → close with durable notes and explicit gaps
```

Useful entry commands:

```bash
ares status
ares asset rank --limit 25
ares run web.crawl --target URL --json
ares run js.analyze --target URL --json
ares live forms --target URL
ares hunt seed --from inject --target 'URL_WITH_REAL_SHAPE' --mode critical
ares hunt auto --max 15
ares finding retest find_...
```

For browser-derived autonomous research:

```bash
ares assessment start --target URL --fresh --heartbeat 30s
ares assessment status assess_... --events 8
ares assessment research assess_...
```

Feed `--api`, `--har`, `--source`, `--identity-a`, and `--identity-b` when those
inputs are actually available. Identity IDs must belong to the selected state.

## Execution and RCE research contract

There is no generic `rce.scan`. Treat RCE as impact reached through a concrete
primitive:

```text
observed input
  → interpreter/shell/template/deserializer/file-processing hypothesis
  → bounded experiment and healthy control
  → harmless execution oracle
  → independent live reproduction
  → controlled-execution claim
```

Currently executable paths include `inject.cmd` and `inject.ssti`. Other
execution families require a real observed surface and a dedicated executor;
do not claim support merely because a type exists in the scientific model.

## Proof contract

Retest until the proof bundle is complete or the hypothesis is contradicted.

| Class | Minimum concrete proof |
|---|---|
| Command/template execution | live deterministic eval, bounded timing differential, or controlled OOB callback |
| SQLi | boolean pair, strong DB fingerprint, or time differential reproduced live |
| SSRF/XXE | internal/file content or controlled OOB hit; payload reflection is insufficient |
| Path/file processing | returned file signature or demonstrated safe downstream impact |
| BOLA/IDOR | identity B accesses identity A's object/action with semantic impact |
| Authentication bypass | token/session issued or protected state reached |
| XSS | executable HTML/JS context; JSON/plain reflection is insufficient |
| Redirect | external `Location` chain |
| Race/business logic | repeated invariant-breaking final state plus non-racing control |
| GraphQL/WebSocket | unauthorized data/action through the specific operation/channel |

High-impact findings normally remain `needs_human` after technical proof. That
is a valid state, not a reason to fabricate approval.

## Coverage gate before stopping

Do not declare the hunt complete until each relevant item is proven, tested and
rejected, blocked with an exact prerequisite, or marked N/A with evidence:

- [ ] execution/injection
- [ ] SSRF and server-side/file-processing paths
- [ ] authorization and object lifecycle
- [ ] authentication/session lifecycle
- [ ] GraphQL/WebSocket/API protocol behavior
- [ ] concurrency and state-transition races
- [ ] business/workflow invariants
- [ ] redirects/CORS/client execution where present
- [ ] authenticated surfaces, or exact missing-account blocker
- [ ] every candidate independently retested
- [ ] no out-of-scope traffic and rate stayed within policy
- [ ] engagement notes updated with tested negatives and remaining gaps

Terminal conditions:

1. Queue is drained and the coverage gate is satisfied.
2. Remaining valuable paths are blocked only on operator-controlled
   prerequisites, recorded precisely.
3. A policy or scope boundary forbids further useful work.
4. The operator stops the hunt.

## Evidence and context discipline

- Evidence remains on disk under `ares://` handles. Prefer capsules and metadata.
- Use `--raw` only for a specific proof question; never paste whole sites or
  mass recon output into model context.
- Use `ares asset rank --limit 25` instead of reading hundreds of hosts.
- Use `ares status` as the dashboard; use verbose lists only for a targeted
  question.
- Record concise engagement facts with `ares memory put` and in the
  engagement's `HUNT-NOTES.md`.
- Do not edit core Go files to store target-specific facts.

## Resume and handoff

Before ending a session, leave a compact durable handoff containing:

```text
scope/config used
assessment or hunt state IDs
surfaces and request shapes tested
findings and proof state
contradicted/healthy controls
blocked prerequisites
coverage gaps
exact next command
```

Resume with:

```bash
ares doctor
ares status
ares assessment list
ares finding list
ares memory list
```

## Failure recovery

Use one targeted diagnostic at a time:

```text
doctor failure      → fix the reported dependency/config only
scope rejection     → verify operator scope; never broaden it yourself
empty/starved queue → mine new request shapes, HAR, OpenAPI, or browser actions
401/403 everywhere  → record boundary; request legitimate session/accounts
OOB blocked         → request collaborator/tunnel prerequisite
bot challenge       → preserve boundary evidence; request operator-assisted session
repeated no-signal  → stop reseeding; move to a different surface/domain
```

## CLI map

```text
ares doctor | version | status | init | scope validate
ares engage init|use|current
ares run <operation> --target … [--json]
ares hunt seed|auto|tick|list|purge|requeue
ares pack run <pack> --target … [--param … --identity-a …]
ares identity bootstrap --role user --label a --cookie '…'
ares finding retest|approve|list|show|report
ares assessment start|status|list|steer|research|report|cancel
ares live redirect|cors|forms --target …
ares oob serve|create
ares asset rank --limit 25
ares memory put|list
ares serve --mcp
```

Benchmark core changes on controlled labs:

```bash
ares benchmark golden-oracles
ares benchmark golden-passive
ares benchmark golden-injection
ares benchmark golden-rce
ares benchmark golden-authz
ares benchmark run --manifest benchmarks/autonomy.example.yaml
```

If a command is unfamiliar, invoke it once without a subcommand to print its
usage. Do not guess flags repeatedly.

---

The operating standard is simple: pursue strong shapes, test competing
hypotheses, preserve controls, prove impact independently, and finish the
coverage record.
