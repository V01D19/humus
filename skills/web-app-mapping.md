---
id: web-app-mapping
name: Web Application Mapping
description: "Map routes, parameters, roles and state transitions from what the app already exposes: portrait, business plane, JS/API inventory, response classification, object graph and same-skin collapse — before any testing."
aliases: [mapping, crawl, content-discovery, surface]
triggers: [crawl, mapping, content discovery, endpoint, parameter, route, attack surface, application recon, JS inventory, surface mapping]
route: recon
---

# Web Application Mapping

<!-- Authority: AGENTS.md > prioritization.md > this skill. Do not weaken scope, evidence or FP gates. -->
<!-- Mapping is NOT testing. Do not open with directory brute, payload spray, or full-template scanning. -->
<!-- Tool watchdog applies: any crawler / JS analyzer / enumerator > 5 minutes triggers the check below. -->
<!-- OOB uses only the user-provided Collaborator/Interactsh domain. Never self-trigger. -->
<!-- Stop at surface-done; hand off to specialist skills for testing. -->

## When to use

Before any injection, access-control, or logic testing. Use when:

- A new URL, a new app, or "I only see a login page".
- You need to know **what** to test before loading `sql-injection` /
  `auth-bypass` / `file-upload`.
- The agent is about to brute directories or spray payloads without a plan.
- You need a route/parameter/role inventory for the current application cluster.

Do **not** use this skill to expand an organization-wide host universe. Map the
current application cluster. Finish it. Then, if scope allows, take the next
cluster.

## Preconditions

- Scope confirmed by `runtime_preflight.py` with explicit `--scope` patterns.
- One authorized target URL or one application.
- A browser you control (Chrome DevTools MCP or manual) for JS/traffic capture.
- The local evidence store already in use (task folder, proxy project, session
  notes) — **do not mint a new tree**.
- Tool watchdog armed (see below).

## Tool watchdog (mandatory rule)

Any command running **more than 5 minutes** triggers:

1. Is it producing output? Inspect log, stdout,
   `ps -o pid,etime,pcpu,pmem,cmd -p <pid>`, `lsof -p <pid>`.
2. Is it stuck? No new lines in 60s, CPU ~0%, network idle.
3. **Ask the user before killing.** Report: elapsed, last output line, suspected
   cause, exact kill command.
4. On approval: `SIGTERM`, wait 10s, then `SIGKILL`.
5. Record in `notes/session-bootstrap.md`: tool, start UTC, kill UTC, reason,
   evidence path.

Applies to crawlers, JS analyzers, `katana`, `gospider`, `waybackurls` batches.

## What must exist (mapping output)

Before any vulnerability skill, these facts must be retrievable:

| Fact | Keep |
| --- | --- |
| Portrait | 3–5 sentences, not an essay |
| Hosts | Business hosts, gateways, API domains this app already named |
| Endpoints | Method, path, params, auth required? |
| Keys | Signing salt, ciphertext id + frontend pubkey, hidden/admin route, hardcoded demo account. Record `none` if absent |
| Response class | Login-gate / differential / unauthenticated exception |
| Object graph | list → detail → attachment / export / approval |

Persist them in the **existing** evidence store. Do not invent a new directory
layout when one is already in play. Empty inventory plus "I will brute paths
next" is a failed mapping.

## Phase 0 — Portrait (mandatory, before any request spray)

Three to five sentences:

- [ ] Who uses this? (consumer / merchant / operator)
- [ ] Core objects? (order, ticket, coupon, document, tenant)
- [ ] Which fields hold money, privilege, or state?
- [ ] What can an unauthenticated caller already touch?

Cannot write it → capture one real page's traffic first. Do not scan into a blank
portrait.

Treat mini-program, native app, GraphQL, WebSocket, batch export,
agent-with-tools, template preview, file convert, and command RPC as **this
site's surface**, not a sidenote.

## Phase 1 — Find the business plane

A login page is a shell. The surface is the post-login business host or the
**same-host gateway behind the form**. Seeing a login page is not a reason to
change assets.

Find the plane **without logging in**:

- [ ] Query: `service=` / `redirect_uri=` / `callback=` / `returnUrl=` /
      `jumpUrl=` / `next=`
- [ ] Client: `env.js` / `baseURL` / `apiHost` / `/prod-api` / `VUE_APP_*` /
      `REACT_APP_*`
- [ ] Transport: 302 `Location`, `X-Frame-Options: ALLOW-FROM`
- [ ] Naming: same-product `api` / `admin` / `gateway` / product host

Someone else's SSO / CAS / OAuth page: do not audit the identity product. Follow
it back to **this** product's business plane. Criterion: the login page's owner
is not this business.

### Alive vs dead

| Treat as alive | Treat as dead |
| --- | --- |
| 401, 403, login wall, admin challenge | Timeout, parking page, no business response |
| Management console challenge | Default CDN / empty static shell with no script |

Alive ≠ grind the form. Captcha OCR, slider farms, and login-box dictionaries
are **not mapping**.

### In-scope form checks (once, then stop)

- [ ] Empty password
- [ ] Skip-password step
- [ ] Extra fields on the login API (`tenant` / `corpId` / `moduleId`)
- [ ] Business paths already visible next to the form (list / detail / stats)

Username and password boxes are **not** business parameters.

## Phase 2 — Inventory from the application

Frontend present: open a business page → collect scripts (including async chunks
and sourcemaps) → extract APIs and keys → capture traffic to fill gaps → persist
endpoints and keys in the existing evidence store.

### JS extracts more than `/api/` paths

For each row, write the value or `none`:

| Extract | Why it is surface |
| --- | --- |
| `/api/` paths, RPC cmd numbers, GraphQL operations | Endpoint list |
| Signing salt, hardcoded key, sign that does not need a cookie | Replay without a session |
| Ciphertext id + frontend public key (modulus / JSEncrypt) | Neighbor-id is encryptable |
| Hidden / admin routes in the router, unpublished chunks | APIs the UI never shows |
| Hardcoded demo account, test tenant, experience entry | A key, not a login-form dictionary |
| Command / template / expression / file-convert / RPC-with-exec / agent tools | Execution plane; do not invent params if none exist |

No frontend / JS blocked: Swagger, OpenAPI, captured traffic, HTML inline, known
gateway prefixes. Do not idle waiting for a full JS dump.

**Frontend present but inventory empty → directory brute is forbidden.**

Docs and debug planes, if this app already linked them: cross-ref `api-testing`
(Phase 0). Exposed VCS / backups: cross-ref `cloud-storage-exposure`. Both are
this cluster's extra planes, not a new search.

## Phase 3 — Classify responses before any probe

| Response | Class | Mapping action |
| --- | --- | --- |
| One sentence "please log in" / `NotLogin`, no list / total / roster / detail | Login gate | Do not mark as an injection surface |
| Has list / total / business fields, even `total=0` | Differential | Keep on the test list |
| Error, 500, timeout, or length/timing off baseline | Differential | Keep; unstable diff → stop after one or two compares |
| Missing a parameter dumps a roster or detail | Unauthenticated exception | Highest-priority unauth surface |

An empty list is "structure returned, count is 0", **not** a login gate.

## Phase 4 — Object graph is surface

Identifiers in any field name (`id` / `userId` / `tenantId` / `fileKey` /
`openid` / ciphertext PK) are surface.

Walk, and write it down:

```text
list → detail → attachment / export / preview / approval
```

- [ ] Parent authorized, child often not.
- [ ] After a list passes, the next surface is the attachment, not a new host.
- [ ] Anything a response newly names — id, download URL, token, internal host,
      role field — goes onto this site's queue **immediately**.
- [ ] Do not drop it when changing pages.

## Phase 5 — Collapse same-skin and same-gate

### Same-skin

Fingerprint-same (title, skeleton, build hash, API prefix, login chain):

- [ ] Pick 2–3 representatives.
- [ ] Siblings only get a glance: new path / new port / another app / another
      `jump` / `service=` / `moduleId` business plane.
- [ ] No new plane → do not open a full matrix.

### Same-gate (all four)

- [ ] Business paths already extracted.
- [ ] Unauthenticated exceptions already probed.
- [ ] Remaining business endpoints return the same login-code family.
- [ ] No unauthenticated other-subject data, and no missing-param dump.

Then stop this gate. Siblings with the same `baseURL` + same code: glance for new
paths or a code change. Auth endpoints (issue session / reset / rebind /
ticket-swap) still go on the list if present; they are not "please log in, so
skip".

**Same host is not same-skin.** Extra paths on the same host always expand.

No business script, default server page, or leftover behind the same login-code
family: falsify once and leave. Do not pad with a full matrix.

## Phase 6 — Surface-done (then hand off)

Mapping is done when:

- [ ] Portrait exists, or this is recorded as a shell with no business object.
- [ ] Endpoint inventory exists (full or degraded); keys have values or `none`.
- [ ] Response classes labeled; unauthenticated exceptions ticked.
- [ ] Object graph recorded, or recorded as unlistable.
- [ ] Same-skin / same-gate leftovers glanced, not rematrixed.
- [ ] Auth endpoints listed if the inventory has issue-session / reset / rebind /
      ticket-swap / 2FA — **listed, not yet exploited**.

Then load the matching specialist skill. Do not start testing inside this file.

### Handoff table

| Surface you drew | Load |
| --- | --- |
| Unauthenticated other-subject data, object ids | `idor-access-control` |
| Issue-session / reset / rebind / ticket-swap | `auth-bypass` |
| Differential filters, URL-fetch params, templates | `sql-injection`, `ssrf`, `xxe` |
| Upload / preview / convert | `file-upload` |
| Money / coupon / stock / approval | `business-logic` |
| REST / GraphQL / gateway docs | `api-testing` |
| Public middleware admin | `403-bypass` |
| CORS / CSRF / clickjacking surface | `cors`, `csrf`, `clickjacking` |
| XSS surface | `reflected-xss`, `stored-xss`, `dom-xss`, `blind-xss` |

## Prioritization hints

| Priority | Surface |
| --- | --- |
| P1 | Admin, billing, tenant isolation, password reset, OAuth callbacks |
| P2 | User data export, messaging, integrations, role changes |
| P3 | Profile fields, search, low-sensitivity settings |
| P4 | Static content and public metadata |

## Evidence

- Baseline request/response for each interesting route.
- Role matrix showing which accounts can reach which routes.
- Parameter table with type, source, and sink hypothesis.
- Portrait (3–5 sentences) in `notes/`.
- Endpoint inventory in `urls/` or the existing evidence store.
- Object graph in `notes/MINDMAP.md`.

## False positives

- Routes that return the same SPA shell for every path (label `spa-fallback`).
- Client-side-only route guards with no server data.
- Parameters ignored by the backend (confirm with differential responses).
- Login-gate responses marked as "injection surface".
- 401/403/login wall treated as dead (they are alive).
- Same-skin siblings rematrixed as if they were new surfaces.
- Homepage 200 called "mapping done".

## Anti-patterns

- Opening with directory brute or full-template scanning.
- Grinding captcha / default passwords on login HTML.
- Seeing a login page and changing assets.
- Extracting only paths; salts, ciphertext ids, hidden routes, demo accounts
  unread.
- Treating 401 / 403 / login wall as dead.
- Pouring a full matrix into the same login-code family.
- Expanding to a new cluster while this application's live surface is unfinished.
- Calling mapping "done" because the homepage returned 200.
- Minting a new notes tree when the workspace or proxy project already holds the
  evidence.

## Reporting

Mapping is **not** a finding. Use it to route specialist playbooks and to prove
authorization boundaries later. Hand off with: portrait, host/API inventory, key
table, response-class labels, object graph, and the same-skin/same-gate collapse
notes.
