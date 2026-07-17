# ARES hunt playbook (agent procedure)

Use ARES as a disciplined, multi-class autonomous bug bounty hunter: capture
real application behavior, test bounded hypotheses, and retain reproducible
proof.

Use this as the **operating procedure** every session.

Tool reference (CLI map, packs, proof table): [`AGENTS.md`](./AGENTS.md).
Do **not** read the full `docs/` tree unless changing core code.

```bash
export PATH="$(pwd)/.ares/bin:$(pwd):$PATH"
ares engage current --json
ares doctor && ares scope validate && ares status
```

---

## North-star rules

1. **Coverage over familiarity** — exercise every relevant research domain, not only login or authorization.
2. **Shapes over hosts** — attack **URLs with params/bodies/object IDs**, not bare hostnames.
3. **Capsules only** — never paste HTML/JSON bodies into chat; use `ares://` + summaries.
4. **Signals ≠ findings** — promote only after `finding retest` / proof checklist.
5. **Scope is law** — out-of-scope never runs; do not expand domains yourself.
6. **Follow `next_actions`** from `ares status` when stuck.
7. **Stop conditions** — empty queue + no new shapes → map more surface or stop; don’t re-seed the same URL forever.

---

## Phase 0 — Engage (once)

| Step | Command / action | Done when |
|---|---|---|
| 0.1 | Confirm written authorization | Yes |
| 0.2 | `ares engage current --json`; resume if active | Active config is valid |
| 0.3 | If inactive, resolve the authoritative program scope/rules read-only and run `ares engage init` | Isolated engagement activated |
| 0.4 | Prefer **staging/non-prod** when program says so | Entry targets chosen from official scope |
| 0.5 | `ares doctor && ares scope validate && ares status` | Runtime green; queue/findings/identities known |
| 0.6 | Optional: `ares hunt purge` if legacy waste hyps | Queue clean |

Missing `ARES_CONFIG` is not a blocker. A unique program name or official
program URL is enough to start read-only scope resolution. If no authoritative
enumerable scope can be established, ask only for the official scope URL or one
explicitly authorized target; never invent domains.

Manual bootstrap equivalent:

```bash
ares engage init --name "Program" \
  --target https://app.authorized.example \
  --domain '*.authorized.example' \
  --exclude excluded.authorized.example \
  --policy safe --rate 2 --concurrency 2 --json
```

**Policy check:** bootstrap defaults to safe. Intrusive packs need active
policy and rules that permit them. Safe-only → recon + live only.

Read the decision directly from `ares engage current --json`. If
`capabilities.intrusive.allowed=true`, fitted non-destructive intrusive packs
are pre-authorized for autonomous execution; do not pause for a duplicate
operator confirmation. If it is false, preserve the policy boundary rather
than silently upgrading the engagement.

---

## Phase 1 — Map (cheap recon)

Goal: **short list of attackable request shapes**, not 500 subdomains in chat.

### 1A — Entry targets (operator or program docs)

Pick 3–8 roots max (app, API, docs, IdP, stage).

### 1B — Compact ops (per root)

```text
ares run technology.identify --target URL --json
ares run web.crawl --target URL --json
ares run js.analyze --target URL --json
# only if redirect / auth boundary observed:
ares run http.request --target URL --method GET --json
ares live forms --target URL
ares live redirect --target URL   # when return/redirect params exist
```

### 1C — Optional mass recon (bounded)

```text
ares run surface.discover --target root.tld --json   # capsule only; do not dump full list
ares asset rank --limit 25                           # worklist
ares run host.probe --target-file …  # only ranked subset
```

**Token rule:** if capsule is huge, **stop reading it** — use `asset rank` / evidence ids only.

### 1D — Build the worklist (you maintain this mentally or in `memory`)

Classify each URL into **lanes** (must diversify):

| Lane | Examples | Why |
|---|---|---|
| **E — Execution/inject** | `cmd=`, `template=`, expressions, search/filter, interpreter inputs | command/template execution, SQLi, XSS |
| **S — Server-side** | fetchers, webhooks `url=`, imports, XML, file/path/upload processing | SSRF, XXE, traversal, upload/file chains |
| **Z — Authz** | `/api/v2/resource/{id}`, admin, org/user scoped | BOLA / mass assign |
| **A — Auth** | OIDC/token/login/oauth authorize | ROPC, oauth, JWT |
| **L — Live** | redirects, CORS-sensitive APIs, forms | open redirect, CORS, form map |
| **P — Protocol** | `/graphql`, `/gql`, WebSockets, REST actions | operation/channel/API semantics |
| **C — Concurrency/logic** | purchase, quota, redemption, multi-step workflow | races, TOCTOU, invariant bypass |

Write 1-line facts (not dumps):

```bash
ares memory put --key surface:primary --value 'stage console + /api/v2 + keycloak realm X'
ares memory put --key lane:inject --value 'https://…/search?q=test ; https://…/api/item?id=1'
```

**Gate to Phase 2:** ≥1 real shape per reachable lane (missing lane = explicit “N/A: reason”).

---

## Phase 2 — Seed (diverse attack queue)

### 2A — Seed **every lane**, not one login

```bash
# Inject-rich (params required for real EV)
ares hunt seed --from inject --target 'https://app/api/v2/item?id=1&filter=x' --mode critical
ares hunt seed --from inject --target 'https://app/search?q=test' --mode critical
ares hunt seed --from inject --target 'https://app/fetch?url=https://example.com' --mode critical

# Authz-shaped (object path / id)
ares hunt seed --from inject --target 'https://app/api/v2/projects/PROJECT_ID' --mode critical

# Auth / IdP
ares hunt seed --from inject --target 'https://idp/…/token' --mode critical
ares hunt seed --from inject --target 'https://idp/…/auth?client_id=…&redirect_uri=…' --mode critical

# GraphQL
ares hunt seed --from inject --target 'https://app/graphql' --mode critical
```

Seed capsule should show `capability_packs` + `families` — expect **inject and** auth/authz/live, not auth alone.

### 2B — Param poverty (fix before spray)

| Symptom | Fix |
|---|---|
| Bare `/api/v2/projects` only | Find real IDs from docs/JS/HAR; seed full URLs |
| SPA shell, no query params | `js.analyze`, crawl deeper, `har import`, OpenAPI if available |
| All 401 | Record `memory` unauth; plan dual identity (Phase 4); still seed with synthetic/path IDs where legitimate |

### 2C — One-shot packs when shape is obvious

```bash
ares pack run inject.sqli --target URL --param id
ares pack run inject.ssrf --target URL --param url
ares pack run auth.ropc --target TOKEN_URL --client-id public-client
ares pack run authz.bola --target URL --identity-a A --identity-b B
ares live cors --target API_URL
```

Prefer **seed + auto** over micromanaging every pack unless steering.

---

## Phase 3 — Execute (conductor)

```bash
ares status
ares hunt auto --max 15
# if stopped on finding: retest that id, then auto again to drain other lanes
ares hunt auto --max 15
ares status
```

| `stopped_on` | Do next |
|---|---|
| `finding` | `ares finding retest find_…` → prove → continue auto for other lanes |
| `blocked` | Read `blocked_on` → Phase 4 (session) or OOB |
| `empty` | Phase 1 map more shapes or Phase 5 report |
| `max` | `status`; if queue left, auto again |

**Do not** only re-seed the IdP after first auth finding. Drain inject/authz/live hyps.

Optional steer:

```bash
ares memory put --key skip_inject.cmd --value 'no host/cmd params observed'
# or assessment path:
ares assessment steer assess_… --target URL --notes 'prioritize SSRF on webhook url='
```

---

## Phase 4 — Identity & OOB (unblock evidence-backed paths)

### Sessions (authz)

When `authz.bola` blocked or APIs are 401 with object IDs:

```bash
ares identity bootstrap --role user --label a --cookie '…'
ares identity bootstrap --role user --label b --cookie '…'
# or Bearer:
ares identity bootstrap --role user --label a --auth-header 'Bearer …'
ares hunt requeue --session
ares hunt seed --from graph --identity-a id_… --identity-b id_…   # if graph has objects
ares hunt auto --max 15
```

**Needs operator:** real dual accounts supplied or permitted by the program. Do not invent sessions.

### OOB (blind SSRF/cmd/XXE)

```bash
ares oob serve --addr 127.0.0.1:8765
# public base via tunnel if target is remote
ares oob create --base https://PUBLIC --note ssrf
ares pack run inject.ssrf --target URL --param url --oob-id oob_…
```

---

## Phase 5 — Prove & package

```bash
ares finding list
ares finding retest find_…
# until proof.proven
ares finding show find_…
# high-blast auth/impact: human approve — do not auto-submit to programs
ares finding approve find_…    # only with operator intent
ares finding report find_… --out reports/…/report.md
```

| Proof gap | Action |
|---|---|
| needs dual session | Phase 4 |
| needs OOB | start collaborator, retest |
| reflect-only XSS | not enough — need HTML context |
| ROPC `unauthorized_client` | not a finding |
| SSRF payload echo only | not internal/OOB — reject |

Write durable notes in engagement dir (`HUNT-NOTES.md`), not in model monologue.

---

## Phase 6 — Autonomous path (optional)

When policy allows intrusive + you want less manual seeding:

```bash
ares assessment start --target https://app.example.com \
  --api openapi.yaml --har session.har \
  --identity-a user-a --identity-b user-b \
  --workers 4 --max-tasks 200 --duration 45m \
  --fresh --heartbeat 30s
ares assessment status assess_… --events 8
ares assessment research assess_…   # compact reasoning
ares assessment report assess_… --out report.md
```

Assessment browser tasks automatically prefer the persistent CDP worker when
Chrome/Brave is available (`ares doctor` shows `browser_available`). CDP keeps
identity contexts isolated, captures executed fetch/GraphQL/WebSocket shapes,
classifies documents/APIs/static resources, and blocks out-of-scope subrequests
before transmission. Complete read interactions are replayed with their
observed method, safe structural headers, body, initiator, page state, and
identity/session reference; incomplete or state-changing observations are
retained with provenance but deferred. With two identities, ownership-bearing
read interactions are ranked for selective cross-identity replay and a stable
differential must reproduce independently before it becomes proof. HTTP mapping
remains the fallback.

Before trusting planner, proof, or browser changes, run the relevant
self-contained golden labs (local Chromium required):

```bash
ares benchmark golden-oracles   # fast, browser-free adversarial proof controls
ares benchmark golden-passive
ares benchmark golden-injection
ares benchmark golden-rce
ares benchmark golden-authz
```

Track planted/discovered flaws, false positives, requests and experiments per
proof, time to proof, scientific completeness, and chain depth. Efficiency is
useful only while healthy controls remain rejected and proof precision stays
intact.

Still: **steer** if stuck on one class; feed HAR/OpenAPI for param density.

---

## Decision tree (quick)

```text
New session?
  → AGENTS.md (tool) + this playbook (procedure)
  → doctor, status

Have attackable shapes with params?
  NO  → Phase 1 map (crawl/js/http/rank); harvest IDs
  YES → Phase 2 seed ALL lanes → Phase 3 auto

Finding promoted?
  → retest until proven → continue other lanes (don’t stop hunt)

Queue blocked on session?
  → dual identity bootstrap → requeue → auto

Queue empty, few lanes covered?
  → map secondary assets (API, GraphQL, webhooks, admin)
  → else stop and write notes

One class monopolizing the hunt?
  → inspect the worklist and seed real shapes from the missing domains
  → do not compensate by rerunning the same pack family
```

---

## Token budget playbook

| Do | Don’t |
|---|---|
| `ares status` as dashboard | `hunt list` full dump every turn |
| Capsules + rank `--limit 25` | Paste subfinder/httpx stdout |
| Seed 5 diverse URLs | Seed `/sign_in` 10 times |
| `finding retest` for proof | Re-run pack hoping for new text |
| `memory put` 1-liners | Re-explain engagement every message |
| Stop when coverage + empty queue | Infinite auto with no new shapes |

**Rough budget:** prefer &lt;15 ARES calls before first diverse seed set; retest only open findings.

---

## Coverage checklist (end of hunt)

Mark each:

- [ ] **Execution/inject:** real command/template/expression/search/filter shapes tested as fitted
- [ ] **Server-side/file:** fetch, webhook, XML, path, import, or upload surfaces tested or N/A
- [ ] **Authz:** object URL seeded; bola blocked→sessions or N/A
- [ ] **Auth:** IdP/login tested only if present
- [ ] **Live:** redirect and/or CORS on relevant APIs
- [ ] **Protocol:** GraphQL/WebSocket/API semantics checked or N/A
- [ ] **Concurrency/business logic:** stateful invariants tested or N/A with reason
- [ ] **Findings:** retested; proven or rejected with reason
- [ ] **Controls:** healthy/contradicted paths retained
- [ ] **Notes:** engagement `HUNT-NOTES.md` updated
- [ ] **No OOS** traffic; rate within scope

The hunt is not complete while a reachable high-value domain remains untested,
even if another class already produced a finding.

---

## Anti-playbook (failure modes)

| Failure | Fix |
|---|---|
| Auth-only tunnel vision | Force lane checklist Phase 1D |
| Scanner cosplay (nuclei spam) | Fitted seed only; oracles decide |
| Param invention | Observe via crawl/js/har/api first |
| Context bloat | Evidence on disk; chat = capsules |
| Premature report | Retest + approve path |
| Ignoring blocked bola | Get identities or document blocker |
| Recon black hole | Rank → frontier → stop |

---

## Minimal command card

```text
status | doctor
run technology.identify|web.crawl|js.analyze|http.request
live forms|redirect|cors
asset rank --limit 25
memory put|list
hunt seed --from inject --target URL --mode critical
hunt auto --max 15
hunt requeue --session
pack run <pack> --target … [--param …]
identity bootstrap --role user --label a|b --cookie|auth-header …
finding list|retest|show|approve|report
assessment start|status|steer|research|report
oob serve / oob create
```

---

*End playbook. Effective hunts = diverse shapes × fitted packs × proof × compact context.*
