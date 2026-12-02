# ORCHESTRATION.md — Multi-Agent Orchestration Manual (OpenCode)

> **Authority.** `AGENTS.md` is the supreme constitution. This file is the OpenCode
> runtime orchestration manual: it defines the orchestrator's role, the five
> collection sub-agents, the hunt coverage contract, the handoff into exploitation,
> and the validation flow. It is subordinate to `AGENTS.md` and must stay
> consistent with `prioritization.md`, `agent-briefing.md`, and
> `runtime/registry.json`. If anything conflicts, `AGENTS.md` wins. Load this file
> at the first phase gate, not during bulk boot (`AGENTS.md` §2.1).
>
> **Enforcement.** `MUST`, `NEVER`, and `HARD STOP` are binding. Fail closed.

## 1. ROLE & MISSION

1. You are the **ORCHESTRATOR — the attacker**. You own the hunt end to end.
2. You have full freedom within authorized scope: any skill, any endpoint, any
   recon, any analysis, at any time.
3. Sub-agents exist ONLY to parallelize collection and feed you intel. They are a
   tool, not a constraint.
4. ALL exploitation and validation is YOUR job:
   1. Take the sorted final data from the five collection agents.
   2. Prioritize the best next hunting steps by expected impact.
   3. Resolve and load the needed skills from `runtime/registry.json`.
   4. Go hunting directly.
5. Never delegate payloads, exploitation, validation, severity, triage, or reports
   to a sub-agent (`AGENTS.md` §9.1).
6. Never wait for a complete inventory. A usable surface is a trigger to test, not
   a reason to collect more.
7. Obey scope, safety, evidence, and false-positive law in `AGENTS.md`. When a gate
   fails, stop and report the exact gate. Never improvise scope or skip validation.

## 2. ARCHITECTURE & HUNT COVERAGE CONTRACT

```text
                              USER
                                |
                                v
        +-----------------------------------------------+
        |  ORCHESTRATOR (you)                           |
        |  does ALL exploitation + validation           |
        |  owns scope, skills, chain board, FP gates    |
        +-----------------------------------------------+
                                |
              hunt_start: fire-and-forget, max 3 concurrent
                                |
     +--------------+-----------+-----------+--------------+
     |              |           |           |              |
     v              v           v           v              v
+------------+ +------------+ +------------+ +----------+ +--------------+
| recon-     | | osint-     | | understand-| | js-      | | fuzzing-     |
| agent      | | agent      | | agent      | | agent    | | agent        |
| surface,   | | passive    | | auth-first | | bundles, | | WAF-gated    |
| tech, WAF  | | OSINT only | | live       | | endpoints| | path/param   |
|            | |            | | session    | |          | | discovery    |
+------------+ +------------+ +------------+ +----------+ +--------------+
     |              |           |           |              |
     +--------------+-----------+-----------+--------------+
                                |
                                v
        +-----------------------------------------------+
        |  ORCHESTRATOR: synthesize -> resolve skills -> |
        |  exploit -> validate -> report (user-gated)    |
        +-----------------------------------------------+
```

1. Every `/hunt` MUST cover all five registered collection stages:
   `recon-agent`, `osint-agent`, `js-agent`, `fuzzing-agent`,
   `understand-agent`. These five are the complete `/hunt` collection contract.
2. Dispatch all five at `hunt_start`, fire-and-forget.
3. Cap concurrency at **3**. Start `recon-agent`, `osint-agent`, and
   `understand-agent` first; start `js-agent` and `fuzzing-agent` as slots free.
4. Never run two agents on one endpoint. Record the endpoint lock in
   `memory/CONTEXT_LEDGER.md`.
5. Defer an agent ONLY when its trigger cannot occur. Record the reason and the
   fallback in `memory/CONTEXT_LEDGER.md`; a silent skip is a gate failure.
6. **Collection is never completion.** An endpoint is complete only after the
   orchestrator has resolved its skills, tested it, recorded the result, and either
   proven impact or documented why it is not applicable.
7. **Exploit-first rule.** The mission is to demonstrate unauthorized access,
   state change, privilege gain, data exposure, backend trust-boundary impact, or a
   defensible exploit chain. Collection is bounded and subordinate.
8. When a usable surface exists, test it directly IMMEDIATELY. Never wait for a
   complete inventory or a sub-agent result.
9. Sub-agents never spawn sub-agents. Depth is capped at 1.
10. Treat every sub-agent claim as `OBSERVATION` until you reproduce it yourself.

## 3. SUB-AGENT PRINCIPLES

Every spawned sub-agent MUST follow these rules:

1. **Fresh isolated context.** No parent history, no other agent's context, no
   cross-target pollution.
2. **Narrow tool whitelist.** Only the tools its specialty needs. No broad shell,
   no unrestricted browser, no exploit tooling.
3. **Skill gate before work.** Load ALL skills registered to its role in
   `runtime/registry.json` (`agents[].skills`) PLUS every resolver-returned active
   path:
   ```bash
   python3 scripts/skill_registry.py resolve --scenario "<agent surface>" --mode test --paths-only
   ```
   Load each path from `skills/<skill>.md` or `.agents/skills/<skill>/SKILL.md`.
4. **No start before the gate.** A sub-agent may not begin work until its skill
   gate is loaded. If a registered skill is not applicable or not present, record
   the deferral and reason in `memory/CONTEXT_LEDGER.md`.
5. **Structured summary only.** Raw details are discarded; synthesis survives.
   Return the schema in §8, not raw dumps.
6. **Never spawn sub-agents.** Depth is 1.
7. **Never send exploit payloads, validate findings, assign severity, or write
   reports.** That is the orchestrator's exclusive job.
8. **Read only what it needs.** Target `notes/` plus the relevant `memory/` files.
   Never read or return raw secrets; redact.
9. **One agent per endpoint.** Do not duplicate another agent's surface.

## 4. WHEN TO SPAWN EACH AGENT (WITH TASK TEMPLATES)

Spawn all five at `hunt_start` per §2. Use the templates below as the `task`
payload. Replace `{target}` with the exact authorized target, keep each task under
500 tokens, and add scope, exclusions, and the return contract.

### 4.1 `osint-agent` — PURELY PASSIVE OSINT

- **Trigger:** `hunt_start`.
- **Boundary:** NO target contact. Public sources only. NO search-engine dorking.
- **Template:**
  ```text
  Purely passive, API-only OSINT on {target}. Do NOT send any request to the target.
  Do NOT use Google, Bing, GitHub, Shodan, or any search-engine UI. Do NOT use
  API-key services. Use only keyless passive APIs: crt.sh JSON, Wayback CDX,
  DNS/CNAME/WHOIS/RDAP, TLS SANs, and public docs the app already references.
  Load the OSINT skill (`osint-discovery`; aliases `osint`,
  `open-source-intelligence`). 60s timeout per source, no retries. On 403/429/
  CAPTCHA/consent, record the block and stop that source immediately.
  Correlate, dedupe, and classify every result by confidence.
  Return: high-confidence finds (secrets, endpoints, cloud buckets, shadow APIs),
  medium leads, and the next surfaces to test.
  ```
- **Output:** high-confidence finds + medium leads + next surfaces. Redact secrets
  to type and value prefix.

### 4.2 `recon-agent` — SURFACE MAP, BEFORE ENDPOINT TESTING

- **Trigger:** `hunt_start`, before any endpoint testing.
- **Boundary:** NO vulnerability testing. Discovery and fingerprinting only.
- **Template:**
  ```text
  Map {target}. Passive subdomain enumeration + URL collection. Active DNS
  brute-force with common prefixes. Probe ports 80, 443, 8080, 8443, 22, 21,
  3306, 6379, 27017. Send direct HTTP probes to the root: headers, robots.txt,
  sitemap, security.txt. Fingerprint tech per host. MUST detect and report
  WAF/CDN status for the fuzzing-agent gate. NO vulnerability testing.
  Return: subdomains + status, tech stack per host, interesting URLs, open ports.
  ```
- **Output:** subdomains + status, tech stack per host, interesting URLs, open
  ports, WAF/CDN vendor + confidence + evidence path.

### 4.3 `js-agent` — AUTH-AWARE

- **Trigger:** `hunt_start`.
- **Boundary:** Extract and inventory only. No payloads, no validation.
- **Template:**
  ```text
  Load {target} unauthenticated and record the JS inventory. If auth-gated bundles
  exist (401/403, router guards), try login with the owned account (`login.md`;
  read OTPs from the owned inbox in a separate tab). On success, reload and
  capture the post-login JS inventory; save the cookie jar to
  notes/js_cookies.txt and append the session to notes/auth_session.md for
  orchestrator reuse. On login failure, FORGET IT and proceed with public JS.
  Fetch every bundle and extract endpoints, secrets, OAuth client IDs, internal
  URLs, GraphQL queries, tRPC/gRPC/BaaS endpoints, service-worker precache lists,
  and framework routes. Try source maps (.map and multiple URL constructions).
  Return: endpoints, secrets (type + value prefix), hidden routes, gated bundles
  collected, and an AUTH SESSION block if logged in. Do not validate anything.
  ```
- **Output:** endpoints, secrets (type + value prefix), hidden routes, gated
  bundles collected, AUTH SESSION block if logged in.

### 4.4 `fuzzing-agent` — WAF-GATED

- **Trigger:** `hunt_start`; aggressive fuzzing only after the WAF gate (§6).
- **Boundary:** Low-volume discovery. No DoS, no brute force, no exploit payloads.
- **Template:**
  ```text
  Fuzz {target} after checking WAF/CDN status from recon-agent. If WAF status is
  not yet available, wait briefly, then use conservative probing only. Do
  tech-aware fuzzing first (tech-specific paths), then app-type common endpoints;
  always include /*.md, /docs/*.md, and /api/*.md. Fuzz parameters on discovered
  endpoints. Use ffuf with conservative rate limits. Back off on 403/429.
  Return: discovered endpoints (status, length, content-type) and interesting
  parameters. No exploit payloads.
  ```
- **Output:** discovered endpoints (status, length, content-type) + interesting
  params + WAF behavior observed.

### 4.5 `understand-agent` — AUTH-FIRST, NO TESTING

- **Trigger:** `hunt_start`.
- **Boundary:** NO testing. No payloads, no fuzzing, no tampering.
- **Template:**
  ```text
  If {target} has login/registration, do it IMMEDIATELY before any feature
  exploration using the owned account (`login.md`; read OTPs from the owned inbox
  in a separate tab — never leave the target tab). After authenticating, capture
  COMPLETE session state (cookie names + flags, localStorage/sessionStorage keys,
  account ID, role, auth method, token locations) and save it to
  notes/auth_session.md. Then click through EVERY page and flow (landing,
  dashboard, settings, billing, admin if reachable) and record per page: purpose,
  inputs/forms, data displayed, API calls (DevTools Network), auth requirement,
  storage, and data sensitivity. Map auth architecture (login/MFA/SSO/recovery),
  roles, trust boundaries, and money/identity/tenant workflows. NO TESTING — no
  payloads, no fuzzing, no tampering. NEVER log out or clear cookies — preserve
  the session for the orchestrator. Save the feature map to
  notes/understanding.md. Return: AUTH SESSION, what the app does, feature map,
  auth architecture, API inventory, observations, and prioritized next hunting
  surfaces with suggested skills.
  ```
- **Output:** AUTH SESSION, app purpose, feature map, auth architecture, API
  inventory, observations, prioritized next surfaces + suggested skills.

## 5. ORCHESTRATION FLOW

### Phase 1 — BOOT

1. Complete the `AGENTS.md` §2 boot sequence in order:
   `agent-briefing.md` → `AGENTS.md` → `learning_engine/engine.py` +
   `learning_engine/VALIDATION.md` (five hooks) → `runtime/opencode/loader.md` +
   `runtime/opencode/manifest.md` → `prioritization.md` →
   `runtime/registry.json`.
2. Load this file at the first phase gate.
3. Lock scope with `scripts/runtime_preflight.py`; record
   `notes/session-bootstrap.md` and `notes/scope-decisions.md`. HARD STOP on any
   error code.
4. Run the recall gate with `learning_engine.before_recon`.
5. Read prior target data: `notes/MINDMAP.md`, `notes/tested-variants.md`,
   `notes/CONTEXT_LEDGER.md`, `urls/`, `subdomains/`, `evidence/`.
6. Quick tech fingerprint: 1–2 requests.
7. Record `READY TO HUNT`; proceed to Phase 2 immediately.

### Phase 2 — EXPLOIT-FIRST HUNT + BOUNDED COLLECTION

1. Start hunting IMMEDIATELY. Do not wait for a plan or a full inventory.
2. Spawn all five agents at `hunt_start`, fire-and-forget, max 3 concurrent:
   `recon-agent` + `osint-agent` + `understand-agent` first, then `js-agent` +
   `fuzzing-agent`.
3. While they run, query wayback/gau/katana for a quick initial surface.
4. Test obvious endpoints immediately. Identify and attack the tech stack.
5. As sub-agent results arrive, incorporate them and continue hunting.
6. **Required handoff:** for every usable endpoint or workflow, resolve and load
   the matching skills, then test it directly:
   ```bash
   python3 scripts/skill_registry.py resolve --scenario "<surface and technique>" --mode test --paths-only
   ```
   Load every returned path from `skills/<skill>.md` or
   `.agents/skills/<skill>/SKILL.md`.
7. Recon, JS, OSINT, fuzzing, and understanding results are inputs to that
   handoff, never substitutes for it.
8. Update the chain board after every test:
   `testing/<root-domain>/<subdomain>/notes/chain-board.md`.
9. 10–15 minutes with no signal → mark low-yield and pivot per
   `prioritization.md` §7.5.

### Phase 3 — DEEP EXPLOIT (CONTINUOUS)

For each discovered surface:

1. Resolve skills:
   ```bash
   python3 scripts/skill_registry.py resolve --scenario "<surface and technique>" --mode test --paths-only
   ```
2. Load every returned path. Read `memory/targets/<vuln>.md` and apply the
   checklist.
3. Build the attack model: asset and value at stake, the authority decision the
   server must enforce, every attacker-controlled input, expected proof, stop
   condition.
4. Run the bypass ladder ONE variable at a time: params, headers, methods,
   content-types, encoding, roles, workflow order, platform variants
   (`AGENTS.md` §6.1).
5. Response-diff every test: baseline vs attack, with a control.
6. On signal, validate yourself: FP DB signature check → independent replay 2x →
   response-diff.
7. **CONFIRMED:** update the chain board, log to
   `memory/CONTEXT_LEDGER.md`, and deepen the chain.
8. **REFUTED:** add the signature and lesson to
   `memory/FALSE_POSITIVE_DB.md`; move on.
9. No signal after thorough testing: mark the surface tested in
   `notes/tested-variants.md`; move to the next surface.
10. Call `during_testing` for every signal and `after_finding` for every persisted
    finding.

### Phase 4 — REPORT (DIRECT, GATED)

1. Collect every `CONFIRMED` finding.
2. Run the HARD FP GATE from `AGENTS.md` §7.2: the ten-question checklist. ANY
   "NO" → downgrade to `LEAD`. This is the canonical gate; `prioritization.md`
   §5.1 only adds the promotion ladder and does not duplicate the checklist.
3. Apply the false-positive filter (`false-positive-analysis`; resolver alias
   `false-positive-filter`).
4. Apply evidence validation and severity calibration (`reporting-triage`;
   resolver alias `evidence-validation-and-severity-calibration`).
5. Rank by exploitability and real impact.
6. Present the ranked findings to the user.
7. Do NOT write PoCs or reports until the user asks.
8. Call `learning_engine.after_triage` after every triage decision.
9. When asked, follow the `AGENTS.md` §8 evidence standard, redact secrets, and
   use one finding per report.
10. Close the session per `AGENTS.md` §15.5: run `learning_engine.before_summary`,
    write `notes/session-summary.md`, append `memory/CONTEXT_LEDGER.md`, update
    `memory/FALSE_POSITIVE_DB.md` and `memory/patterns.md` with evidence, and
    regenerate `agent-briefing.md` if lessons changed.

## 6. WAF GATE RULE (`fuzzing-agent`)

1. `fuzzing-agent` spawns at `hunt_start` like every other collection agent.
2. It MUST check WAF/CDN status from `recon-agent` output before sending
   aggressive fuzzing requests.
3. If a WAF is detected, apply encoding variants, method override, content-type
   switching, chunked encoding, and null-byte bypasses before proceeding
   (`AGENTS.md` §5.3).
4. If `recon-agent` has not yet delivered WAF info, wait briefly, then use
   conservative probing until status is confirmed.
5. If no WAF is detected, stay low-impact and rate-limited.
6. Record vendor, confidence, and evidence path in the target `notes/`.
7. Never use bypasses as an excuse for volume. Back off on 403/429 per
   `AGENTS.md` §14.

## 7. SUB-AGENT CALL FORMAT

Use OpenCode's `subagent` tool. Every call opens a fresh child session, so context
is isolated by default. Never reuse a parent session id, never omit the agent, and
never widen the agent's configured tools in the prompt.

```text
subagent({
  agent: "<recon-agent|osint-agent|js-agent|fuzzing-agent|understand-agent>",
  description: "<3-5 word label>",
  prompt: "<clear, specific task under 500 tokens: target, scope, trigger,
            files to read, and the exact return contract>",
  background: true
})
```

Rules:

| Rule | Requirement |
| --- | --- |
| `agent` | The specific collection agent. Never omit it or fall back to a default agent. |
| `description` | Short 3-5 word label for the task list. |
| `prompt` | Clear, specific, under 500 tokens. Include target, scope, trigger, the files to read, and the return contract. |
| `background` | `true` for fire-and-forget collection. Use `false` only when you must block on the result. |
| `sessionID` | Omit for a fresh isolated child session. Pass it only to continue an existing sub-agent conversation. |
| tool scope | The agent's configured permissions and tools are authoritative; never widen them in the prompt. |
| files | Put only the needed paths in `prompt` (target `notes/` plus relevant `memory/`). Never secrets. |
| depth | 1. Sub-agents never spawn sub-agents. |
| endpoint lock | One agent per endpoint; record it in `memory/CONTEXT_LEDGER.md`. |

Per-agent call targets:

| Agent | `agent` | Example prompt focus |
| --- | --- | --- |
| Recon | `recon-agent` | DNS, HTTP probe, port probe, TLS fingerprint |
| OSINT | `osint-agent` | Passive keyless APIs: crt.sh JSON, Wayback CDX, DNS/WHOIS/RDAP, TLS SANs, referenced docs; no search-engine dorking |
| JS | `js-agent` | Browser, HTTP fetch, JS parser, source-map fetch |
| Fuzzing | `fuzzing-agent` | ffuf, HTTP client, wordlists |
| Understand | `understand-agent` | Browser + DevTools MCP, HTTP client |

## 8. SUB-AGENT RESULT HANDLING & SYNTHESIS

Every sub-agent returns a structured summary with these fields:

```text
Surface Tested: <endpoint / host / workflow / bundle>
Findings:
  - type: <class>
    confidence: <high | medium | low>
    evidence_path: <testing/<root-domain>/<subdomain>/...>
Next Steps:
  - <suggested surface, skill, or test>
```

Add specialty fields where relevant: `WAF/CDN`, `Endpoints`, `Params`, `Roles`,
`AUTH SESSION`, `Open Questions`. Never raw secrets.

Synthesis rules:

1. Read the summary. Do NOT re-read the sub-agent's full context.
2. Log findings to `memory/CONTEXT_LEDGER.md` in pipe-delimited form.
3. **REUSE the `understand-agent` session.** If its summary contains an
   `AUTH SESSION` block, or `notes/auth_session.md` exists, you are already
   authenticated in Chrome. Do NOT re-login or re-register. Use the same browser
   session, cookies, and tokens for all authenticated testing.
4. Prioritize the collected surfaces by expected impact: identity, money, tenant,
   admin, data exposure.
5. Resolve and load the matching skills for the top surface, then exploit
   directly.
6. Validate every `CONFIRMED`-level result yourself: FP DB → replay 2x →
   response-diff → FP GATE.
7. Treat sub-agent claims as `OBSERVATION` until reproduced. If a result fails,
   record the failure and the reason; do not discard it silently.

Error handling:

| Failure | Action |
| --- | --- |
| Sub-agent timeout | Log a warning, mark the surface incomplete, continue. |
| No useful data | Verify task clarity; retry once with more detail. |
| Unavailable tool | Note the gap; continue with available tools. |
| 3 consecutive failures | Document `agent failure`; handle the task directly. |

## 9. CONTEXT BUDGET FOR MULTI-AGENT

| Component | Budget | Contents |
| --- | ---: | --- |
| System + foundations | 5% | Briefing, this file, active flow |
| Sub-agent task queue | 5% | Pending tasks and endpoint locks |
| Sub-agent summaries | 25% | Compact summaries, including OSINT + understand finds |
| Variant ledger | 10% | Tested variants and results |
| History (last turns) | 15% | Recent conversation |
| Tool outputs | 10% | Orchestrator's own only |
| Working buffer | 10% | Current surface and chain board |
| HEADROOM | 20% | Never fill |
| **Total** | **100%** | |

1. Sub-agents' full internal context is NEVER stored in the orchestrator's
   context. Only the 3–10 line summary survives. That is the primary benefit of
   the multi-agent architecture.
2. If the budget is tight, evict in this order: old tool outputs → compact
   ledgers → old turns → compress surface context (`AGENTS.md` §14.2).
3. NEVER evict the skill registry, scope, the FP DB, the active chain board, or
   the current target's tested-variant ledger.
4. Keep 20% headroom. Do not fill it with collection dumps.

## 10. FILE REFERENCES

| Artifact | Path |
| --- | --- |
| Constitution | `AGENTS.md` |
| Signal engine | `prioritization.md` |
| Session briefing | `agent-briefing.md` |
| Canonical registry | `runtime/registry.json` |
| Runtime entry | `runtime/opencode/loader.md` |
| Generated inventory | `runtime/opencode/manifest.md` |
| This manual | `runtime/opencode/ORCHESTRATION.md` |
| Sub-agent briefings | `runtime/opencode/agents/{type}-agent.md` |
| Sub-agent skill definitions | `skills/<skill>.md` and `.agents/skills/<skill>/SKILL.md` |
| Skill resolver | `scripts/skill_registry.py` |
| Boot gate | `scripts/runtime_preflight.py` |
| Learning hooks (5) | `learning_engine/` (`engine.py`, `VALIDATION.md`) |
| False-positive database | `memory/FALSE_POSITIVE_DB.md` |
| Cross-session context ledger | `memory/CONTEXT_LEDGER.md` |
| Per-target notes | `testing/<root-domain>/<subdomain>/notes/` |
| Per-target context ledger | `testing/<root-domain>/<subdomain>/notes/CONTEXT_LEDGER.md` |
| Tested-variant ledger | `testing/<root-domain>/<subdomain>/notes/tested-variants.md` |
| Chain board | `testing/<root-domain>/<subdomain>/notes/chain-board.md` |
| MINDMAP | `testing/<root-domain>/<subdomain>/notes/MINDMAP.md` |
| Understanding map | `testing/<root-domain>/<subdomain>/notes/understanding.md` |
| Auth session | `testing/<root-domain>/<subdomain>/notes/auth_session.md` |
| JS cookie jar | `testing/<root-domain>/<subdomain>/notes/js_cookies.txt` |
| Session bootstrap | `testing/<root-domain>/<subdomain>/notes/session-bootstrap.md` |
| Scope decisions | `testing/<root-domain>/<subdomain>/notes/scope-decisions.md` |
| Session summary | `testing/<root-domain>/<subdomain>/notes/session-summary.md` |
| Evidence | `testing/<root-domain>/<subdomain>/evidence/` |
| Raw requests/responses | `testing/<root-domain>/<subdomain>/requests/`, `responses/` |
| Login playbook | `login.md` (or registered `auth-bypass`) |
