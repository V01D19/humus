# OpenCode Runtime Manifest

## 1. HEADER

| Field | Value |
| --- | --- |
| **Version** | `1.0` (registry version `1`) |
| **Runtime** | OpenCode — Practical 4-Phase Interleaved Flow |
| **Last Updated** | `2026-12-02` |
| **Purpose** | Define what OpenCode provides, requires, and governs. The canonical source is `../registry.json` (`runtime/registry.json`); this file is a hand-maintained compatibility view. |

> **Do not regenerate.** This is a hand-maintained compatibility document, not a
> generated artifact. Do not overwrite it with `python3 scripts/skill_registry.py
> manifest`; keep any generated inventory in a separate file.
>
> **Authority.** `runtime/registry.json` is the authoritative machine-readable
> source for skills, aliases, routes, agents, and commands. This file is a
> **compatibility view** only. If this file conflicts with `AGENTS.md`,
> `prioritization.md`, `agent-briefing.md`, `runtime/opencode/ORCHESTRATION.md`,
> or `runtime/registry.json`, the higher-authority source wins.

Read this file with `runtime/opencode/loader.md` and
`runtime/opencode/ORCHESTRATION.md`. The loader is the entry point; the
orchestration manual defines the phase gates. This manifest is the consolidated
inventory and contract summary.

---

## 2. RUNTIME PROFILE

| Dimension | OpenCode runtime |
| --- | --- |
| **Architecture** | Multi-Agent: one `orchestrator` plus five collection sub-agents (`osint-agent`, `recon-agent`, `js-agent`, `fuzzing-agent`, `understand-agent`). The orchestrator does **ALL** exploitation and validation. |
| **Workflow** | Exploit-first orchestrator: BOOT → resolve skills → immediate exploit loop with bounded OSINT, recon, JS, fuzzing, and understanding → validate → REPORT. |
| **Context strategy** | The orchestrator loads foundations plus `runtime/opencode/ORCHESTRATION.md` (the latter at the first phase gate per `AGENTS.md` §2.1). Sub-agents get fresh isolated context per spawn. |
| **Skill activation** | Every agent resolves the scenario via `scripts/skill_registry.py` and loads every returned active skill path. |
| **Sub-agent types** | `osint-agent`, `recon-agent`, `js-agent`, `fuzzing-agent`, `understand-agent`. |
| **Phase coverage** | BOOT (<5 min) → DISPATCH (parallel sub-agents) → SYNTHESIS → EXPLOIT (orchestrator direct) → REPORT (gated). |
| **Parameter testing** | Orchestrator only; comprehensive coverage of all applicable vectors. |
| **Memory model** | The orchestrator maintains `memory/CONTEXT_LEDGER.md`, sub-agent summaries, and the tested-variant ledger. Sub-agents are stateless across spawns. |
| **Scope model** | Scope is locked at start. The scope-expansion protocol in `AGENTS.md` §3.6 is applied before any expansion. Sub-agents inherit scope constraints. |
| **Learning** | The orchestrator calls the learning engine. Sub-agents do not persist learning. |
| **Reporting** | Gated — no auto-reports. A REPORTABLE finding is eligible, not submitted. |
| **Parallelism** | Maximum 3 concurrent sub-agents: recon → OSINT → understand → js → fuzzing waves. |

### 2.1 Registered commands (compatibility view)

| Command | Path | Purpose |
| --- | --- | --- |
| `hunt` | `.opencode/commands/hunt.md` | Run a scoped hunting session against an authorized target. |
| `scan` | `.opencode/commands/scan.md` | Run a low-impact automated scan and triage the output. |
| `recon` | `.opencode/commands/recon.md` | Discover and map the target surface. |
| `osint` | `.opencode/commands/osint.md` | Passive OSINT collection via osint-agent and osint-discovery; no search-engine dorking. |
| `understand` | `.opencode/commands/understand.md` | Explain the current target, findings, and open questions. |
| `update` | `.opencode/commands/update.md` | Run the offline writeup ingestion and learning pipeline. |
| `report` | `.opencode/commands/report.md` | Turn a confirmed finding into a submission-ready report. |
| `mindmap` | `.opencode/commands/mindmap.md` | Render the current attack-surface and finding graph. |
| `ctf` | `.opencode/commands/ctf.md` | Solve an authorized CTF challenge or HTB/THM machine (foothold + privilege escalation). |

---

## 3. WHAT OPENCODE PROVIDES

Shared knowledge is a **read-only reference**. It informs the hunt; it never
replaces `AGENTS.md`, the phase gates, or the resolver.

| Capability | Canonical source | Runtime use |
| --- | --- | --- |
| **Canonical skill registry** | `runtime/registry.json` | All skills indexed by attack surface, load order, and autonomous directives. All agents use it as truth. |
| **Signal prioritization** | `prioritization.md` | P1–P4, chain analysis, and when to stop. Reference only — the flow is defined in `runtime/opencode/ORCHESTRATION.md` and `AGENTS.md`. |
| **Foundation rules** | `skills/master-bugbounty-rules.md` | Load first. Runtime rule file; the registry foundation remains `recon-methodology`. |
| **Learning engine skill** | `.agents/skills/learning-engine-integration/SKILL.md` | Load second. Defines the five-hook integration contract. |
| **Session briefing** | `agent-briefing.md` | Read first, every session. Regenerated knowledge state. |
| **Memory base** | `memory/` | `methodology.md`, `patterns.md`, `report-lessons.md`, `FALSE_POSITIVE_DB.md`, `CONTEXT_LEDGER.md`, and `targets/`. |
| **Evidence repository** | `writeups/` | `index.md`, `processed/`, and `raw/` populated through `/update`. |
| **Skill library** | `skills/` + `.agents/skills/` | One file per skill, loaded on demand, never duplicated locally. |
| **Learning engine** | `learning_engine/` | Python module exposing five public hooks. |
| **Multi-agent config** | `runtime/opencode/ORCHESTRATION.md` + `runtime/opencode/agents/` | Five collection briefings plus registered compatibility role contracts. |
| **Runtime config** | `runtime/opencode/loader.md` + `runtime/opencode/manifest.md` | Entry point and this compatibility view. |

---

## 4. WHAT OPENCODE REQUIRES AT STARTUP

### 4.1 Required files and folders

| File or artifact | Purpose | Location |
| --- | --- | --- |
| `AGENTS.md` | Supreme constitution; wins every conflict | `AGENTS.md` |
| `agent-briefing.md` | Regenerated knowledge state; read first | `agent-briefing.md` |
| `runtime/registry.json` | Canonical machine-readable source | `runtime/registry.json` |
| `prioritization.md` | P1–P4 signal engine and reporting thresholds | `prioritization.md` |
| **master-bugbounty-rules skill** | Foundation rules; load first | `skills/master-bugbounty-rules.md` (runtime copy: `.agents/skills/master-bugbounty-rules/SKILL.md` when present) |
| **learning-engine-integration skill** | Five-hook contract; load second | `.agents/skills/learning-engine-integration/SKILL.md` |
| `skills/` folder | Source skill playbooks | `skills/<skill>.md` |
| `memory/` folder | Persistent memory base | `memory/` (`methodology.md`, `patterns.md`, `report-lessons.md`, `FALSE_POSITIVE_DB.md`, `CONTEXT_LEDGER.md`, `targets/`) |
| `learning_engine/` | Python module with five hooks | `learning_engine/` |
| `writeups/` folder | Raw and processed writeup corpus | `writeups/` (`index.md`, `processed/`, `raw/`) |
| `testing/` folder | Per-target evidence trees | `testing/<root-domain>/<subdomain>/` |
| `runtime/opencode/ORCHESTRATION.md` | Phase gates, ownership, routing, hard stops | `runtime/opencode/ORCHESTRATION.md` |
| `runtime/opencode/loader.md` | Runtime entry point | `runtime/opencode/loader.md` |
| `runtime/opencode/agents/*.md` | Compatibility role contracts (orchestrator, recon, hunter, triager, reporter, learner) | `runtime/opencode/agents/` |
| `.opencode/agents/*.md` | Executable collection sub-agents (`mode: subagent`) | `.opencode/agents/` |
| `scripts/skill_registry.py` | Deterministic scenario-to-skill resolver | `scripts/skill_registry.py` |
| `scripts/runtime_preflight.py` | Boot gate and session bootstrap creator | `scripts/runtime_preflight.py` |

If a required foundation path is missing, **fail closed**: record the gap in
`notes/tested-variants.md` and `memory/CONTEXT_LEDGER.md`, and never substitute an
unregistered skill (`AGENTS.md` §2.5).

### 4.2 Workspace requirements

| Requirement | Standard |
| --- | --- |
| **Target tree** | `testing/<root-domain>/<subdomain>/` |
| **Root-domain target** | Preflight uses the `_root` subdomain folder when the target equals the root domain. |
| **Standard subfolders** | `notes`, `requests`, `responses`, `screenshots`, `scripts`, `scans`, `wordlists`, `urls`, `subdomains`, `evidence`, `reports` |
| **Session bootstrap** | `testing/<root-domain>/<subdomain>/notes/session-bootstrap.md` |
| **Auth handoff** | `testing/<root-domain>/<subdomain>/notes/auth_session.md` |
| **Browser** | Chrome plus the Chrome DevTools MCP for application exploration, network capture, storage inspection, and visibility. |
| **Terminal tools** | `ffuf`, `httpx`, `katana`, `nuclei`, `subfinder`, `amass`. Verify availability before use; record any gap instead of improvising. |
| **OOB collaborator** | Optional user-provided Burp Collaborator domain. Record it in `notes/session-bootstrap.md`. **Never curl, open, browse, or resolve it directly** — embed it in payloads only. |

### 4.3 Preflight pass conditions

Run the boot gate from the hunting root:

```bash
python3 scripts/runtime_preflight.py \
  --mode hunt \
  --target <host> \
  --root-domain <root-domain> \
  --scope "<scope-patterns>" \
  --workspace "$PWD" \
  --json
```

Pass only when all are true:

- `ok: true`
- `allowed: true`
- `status: "ok"`
- `testing_dir` exists and matches `testing/<root-domain>/<subdomain>/`
- `bootstrap` exists at `testing/<root-domain>/<subdomain>/notes/session-bootstrap.md`
- `tree` contains every standard folder listed in §4.2

Hard stop on any error code: `out_of_scope`, `subdomain_mismatch`,
`workspace_escape`, `missing_memory_infrastructure`, `invalid_target`,
`invalid_root_domain`, or `invalid_mode`.

The required memory files checked by preflight are
`memory/report-lessons.md`, `memory/patterns.md`, `memory/methodology.md`,
`memory/FALSE_POSITIVE_DB.md`, and `memory/CONTEXT_LEDGER.md`.

---

## 5. AGENT DEFINITIONS

### 5.1 Orchestrator (main agent)

| Property | Contract |
| --- | --- |
| **Agent ID** | `orchestrator` |
| **Role** | Main agent and sole attacker. Full tool access and full freedom within authorized scope. |
| **Exploitation** | Performs **ALL** exploitation and validation directly. Never delegates payloads, validation, severity, triage, or reports. |
| **Inputs** | The sorted final data from the five collection agents. |
| **Responsibilities** | Decompose collection into the five parallel sub-agents; consume and prioritize their output; resolve and load skills; hunt directly; validate against the FP gate; own scope, the chain board, and every final decision. |
| **Tools** | Full: `read`, `write`, `glob`, `grep`, `web_search`, `bash`, `subagent`, Chrome browser + DevTools MCP. |
| **Loaded at boot** | `agent-briefing.md` → `AGENTS.md` → foundations (`learning_engine/engine.py` + `learning_engine/VALIDATION.md`, `skills/master-bugbounty-rules.md`, then `.agents/skills/learning-engine-integration/SKILL.md`) → `runtime/opencode/loader.md` → `runtime/opencode/manifest.md` → `prioritization.md` → `runtime/registry.json`. Load `runtime/opencode/ORCHESTRATION.md` at the first phase gate, before DISPATCH, per `AGENTS.md` §2.1. |
| **Hard stops** | No authorization or no explicit scope match; target outside the approved root; destructive request; credentials or customer data in logs or reports; destructive payload without explicit program permission. |

### 5.2 Collection sub-agent registry

All five sub-agents run in fresh child sessions via `subagent`. They collect; the
orchestrator exploits.

| Agent ID | Role | Tool whitelist | Max spawns/session | Context |
| --- | --- | --- | ---: | --- |
| `osint-agent` | Passive OSINT: API-only public-source discovery without search-engine dorking or target contact. | `read`, `glob`, `grep`, `webfetch` (keyless public APIs only), `bash` (passive API calls only; no `web_search`) | 2 | fresh child |
| `recon-agent` | Passive and active recon: subdomains, dangling-DNS takeover candidates, URLs, tech fingerprint, DNS brute-force, port probes, HTTP probes, WAF/CDN detection. | `read`, `glob`, `grep`, `web_search`, `bash` (`subfinder`, `amass`, `httpx`, `katana`, `waybackurls`, `gau`, `curl`, `Test-NetConnection`) | 2 | fresh child |
| `js-agent` | JavaScript bundle and source-map analysis; AUTH-AWARE. | `read`, `glob`, `grep`, `web_search`, `bash` (`curl`, `python`), Chrome MCP | 4 | fresh child |
| `fuzzing-agent` | Tech-aware endpoint and parameter fuzzing; WAF-GATED. | `read`, `write`, `glob`, `bash` (`ffuf`, `curl`, `httpx`) | 6 | fresh child |
| `understand-agent` | AUTH-FIRST browse and click; maps the app and delivers the live session to `notes/auth_session.md`; **NO testing**. | `read`, `glob`, `grep`, `web_search`, `bash` (safe GET only), Chrome MCP | 2 | fresh child |

Agent-specific boundaries:

- `osint-agent` is **purely passive**. It never sends a request to the target.
- `recon-agent` performs discovery and fingerprinting only. No exploit payloads,
  no aggressive fuzzing, no auth bypass. It reports dangling CNAME/NS/MX
  candidates from `subdomain-takeover` but never claims a resource.
- `js-agent` is **auth-aware**. It may log in with the owned account to collect
  gated bundles. It extracts and inventories only; no payloads, no validation.
- `fuzzing-agent` is **WAF-gated**. It waits for `recon-agent` WAF/CDN status
  before aggressive fuzzing and stays low-volume.
- `understand-agent` is **auth-first and NO testing**. It logs in, maps roles,
  states, workflows, and trust boundaries, and hands the live session to the
  orchestrator. It never logs out or clears cookies.

`js-agent` and `understand-agent` return the `AUTH SESSION` block and cookie
artifacts to the orchestrator. The orchestrator persists them to
`notes/auth_session.md` and `notes/js_cookies.txt` when the agent's whitelist is
read-only.

### 5.3 Spawning rules

| Rule | Requirement |
| --- | --- |
| **Call shape** | `subagent(agent=..., description=..., prompt=..., background=true)` |
| **Context** | Every call opens a fresh child session. Omit `sessionID` for isolation; pass it only to continue an existing sub-agent. |
| **Agent** | Always provide the specific `agent`. **Never** omit it or fall back to `default`. |
| **Tool scope** | The agent's configured permissions and tools are authoritative. Never widen them in `prompt`. |
| **Concurrency** | Maximum 3 concurrent sub-agents. |
| **Endpoint lock** | Never run two agents on one endpoint. Record the lock in `memory/CONTEXT_LEDGER.md`. |
| **Failure handling** | 3 consecutive failures → document `agent failure`, handle the task directly once, then skip and record the gap. |
| **Timeout** | 5 minutes default; 10 minutes for `recon-agent` and `understand-agent`. |
| **Depth** | 1. Sub-agents never spawn sub-agents. |
| **Task size** | Under 500 tokens: target, scope, trigger, and the exact return contract. |
| **Files** | Put only the needed paths in `prompt` (target `notes/` plus the memory files the agent needs). Never secrets. |

### 5.4 Sub-agent briefings

Each spawn loads `.opencode/agents/{type}-agent.md`, the executable agent file
(`mode: subagent`). The briefing defines the agent's identity, tool whitelist,
procedure, output format, and quality rules. The longer prose briefing remains at
`runtime/opencode/agents/{type}-agent.md` for reference.

| Executable agent file | Agent |
| --- | --- |
| `.opencode/agents/osint-agent.md` | `osint-agent` |
| `.opencode/agents/recon-agent.md` | `recon-agent` |
| `.opencode/agents/js-agent.md` | `js-agent` |
| `.opencode/agents/fuzzing-agent.md` | `fuzzing-agent` |
| `.opencode/agents/understand-agent.md` | `understand-agent` |
| `.opencode/agents/ctf-agent.md` | `ctf-agent` |

`ctf-agent` is the read-only artifact/file/PCAP analyzer for `/ctf`. It is
**not** part of the five-agent `/hunt` collection contract and is never spawned
by `/hunt`; `/ctf` may spawn it alongside `ctf-methodology` and
`privilege-escalation`.

### 5.5 Registered compatibility role contracts

The registry also retains five role contracts that are **not** part of the
five-agent `/hunt` collection contract. They remain registered for compatibility
and may be used outside the OpenCode multi-agent hunt flow.

| Agent ID | Path | Role |
| --- | --- | --- |
| `recon` | `runtime/opencode/agents/recon.md` | Discovers and maps the authorized attack surface. |
| `hunter` | `runtime/opencode/agents/hunter.md` | Executes safe validation playbooks and captures evidence. |
| `triager` | `runtime/opencode/agents/triager.md` | Disproves weak findings and classifies confirmed impact. |
| `reporter` | `runtime/opencode/agents/reporter.md` | Produces reproducible, severity-scored submissions. |
| `learner` | `runtime/opencode/agents/learner.md` | Distills lessons and updates the learning engine and memory. |

### 5.6 Sub-agent output contract

Every sub-agent returns a structured summary, never raw context:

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
`AUTH SESSION`, `Open Questions`. Never return raw secrets.

**Handoff rule:** every endpoint a sub-agent finds is handed to the orchestrator.
The orchestrator resolves the matching skills, loads them, tests the endpoint
directly, and records the result in the tested-variant ledger. Collection is never
completion.

---

## 6. WORKFLOW EXECUTION MODEL

Every hunt follows this orchestrated dispatch sequence.

### 6.1 Numbered sequence

1. **BOOT (<5 min):** read `agent-briefing.md` → read `AGENTS.md` → load
   foundations → read `runtime/opencode/ORCHESTRATION.md` at the first phase gate,
   before dispatch → lock scope with `scripts/runtime_preflight.py` → quick
   fingerprint → check workspace history (`notes/MINDMAP.md`,
   `notes/tested-variants.md`, `notes/CONTEXT_LEDGER.md`, `urls/`, `subdomains/`,
   `evidence/`) → session bootstrap → record `READY TO DISPATCH`.

2. **DISPATCH ALL COLLECTION AGENTS at `hunt_start`:** maximum 3 concurrent.
   Start `recon-agent` + `osint-agent` + `understand-agent` first, then
   `js-agent` + `fuzzing-agent` as slots free.
   - `recon-agent`: passive + active recon plus WAF/CDN detection.
   - `osint-agent`: passive OSINT.
   - `understand-agent`: auth-first, delivers the live session — no re-login.
   - `js-agent`: auth-aware bundle and source-map analysis.
   - `fuzzing-agent`: WAF-gated path and parameter discovery.

   Do **not** wait. Start exploiting immediately. As results arrive, update
   `memory/CONTEXT_LEDGER.md` and incorporate them.

3. **EXPLOIT ORCHESTRATOR DIRECT (continuous):** per surface, resolve and load
   skills (`python3 scripts/skill_registry.py resolve --scenario "<surface>" --mode
   test --paths-only`) → build the attack model → capture a baseline → run the
   bypass ladder (params, headers, methods, content-type, encoding, roles) →
   response-diff every test → update `memory/CONTEXT_LEDGER.md`. Prioritize using
   the `understand-agent` feature map: money, identity, tenant, admin, and data
   first.

4. **VALIDATE ORCHESTRATOR DIRECT:** for each HIGH-CONFIDENCE+ finding, run the FP
   DB signature check → independent replay 2x → response-diff → the HARD FP GATE
   from `AGENTS.md` §7.2. **CONFIRMED** → update the chain board and evidence
   path. **REFUTED** → add the signature and lesson to
   `memory/FALSE_POSITIVE_DB.md`.

5. **REPORT (gated):** collect every CONFIRMED finding → FP filter + evidence
   validation → rank by exploitability → structured summary in `notes/`. **No
   PoCs or reports until the user asks.**

### 6.2 Phase mapping

| `AGENTS.md` phase | Manifest operational stage | Owner |
| --- | --- | --- |
| Phase 0 — BOOT | BOOT | Orchestrator |
| Phases 1–2 — SURFACE DISCOVERY ↔ EXPLOIT | DISPATCH + SYNTHESIS + EXPLOIT | Five sub-agents + orchestrator |
| Phase 3 — REPORT | REPORT | Orchestrator |

### 6.3 Dispatch waves

| Wave | Agents | Trigger |
| --- | --- | --- |
| **Wave 1** | `recon-agent`, `osint-agent`, `understand-agent` | `hunt_start` |
| **Wave 2** | `js-agent`, `fuzzing-agent` | As Wave 1 slots free; `fuzzing-agent` also waits for the WAF gate |

### 6.4 Key discipline requirements

| Discipline | Requirement |
| --- | --- |
| **Multi-agent** | The orchestrator has full freedom; every hunt covers all five collection stages; direct work never replaces handoff records. |
| **Exploitation** | Only the orchestrator exploits. |
| **Validation** | Only the orchestrator validates. |
| **Startup** | Foundations at boot and `runtime/opencode/ORCHESTRATION.md` at the first phase gate, within 5 minutes; everything else on demand. |
| **Sub-agent context** | Always isolated. Never store a sub-agent's full context. |
| **Tool whitelists** | Narrow per role; match the registry exactly. |
| **Scope** | Locked at start. Expand only for an active exploit chain, a related critical surface, shared infrastructure, or explicit user approval, after the `AGENTS.md` §3.6 scope-expansion protocol. |
| **Context budget** | Target 25% headroom; never drop below the 20% floor in `runtime/opencode/ORCHESTRATION.md` §9. Never store sub-agent contexts. |
| **Finding pipeline** | `OBSERVATION` → `LEAD` → `HIGH-CONFIDENCE LEAD` → `CONFIRMED` → `VALIDATED` → `REPORTABLE`. |
| **No progress** | 5 same-pattern results → change surface. |
| **Circuit breaker** | 5× 403/429 → 60-second backoff → stop the surface. |
| **Sub-agent failures** | 3 consecutive failures → document, handle directly once, then skip. |
| **Parallelism** | Maximum 3 concurrent; never two agents on one endpoint. |
| **Memory** | The orchestrator keeps the context ledger, sub-agent summaries, and variant ledger. |
| **Bypass strategy** | 3–5 families on promising leads; exhaust all reasonable families before declaring a surface secure. |
| **Evidence** | Raw HTTP from the orchestrator's own evidence files; sub-agent claims never substitute. |
| **Reporting** | Gated. No auto-reports. |
| **Browser** | Reuse the window; new tab by default. Reuse the `understand-agent` session; never re-login. |

---

## 7. SKILL ACTIVATION MANIFEST

OpenCode automatically activates all applicable skills per discovered surface. The
orchestrator and every sub-agent resolve the scenario and load every returned
active skill path before testing.

### 7.1 Mandatory load order

1. `skills/master-bugbounty-rules.md` — foundation rules.
2. `.agents/skills/learning-engine-integration/SKILL.md` — five-hook contract.
3. All other skills per category as triggered. Resolver output is ordered,
   deduplicated, and always begins with the registry foundation,
   `recon-methodology`.

Sub-agents also load every skill registered to their role in
`runtime/registry.json` (`agents[].skills`) in addition to the resolver output. No
agent starts work before its skill gate is loaded.

Run the resolver before **any** test:

```bash
python3 scripts/skill_registry.py resolve \
  --scenario "<surface and technique>" \
  --mode test \
  --paths-only
```

Load every returned path from `skills/<skill>.md` or
`.agents/skills/<skill>/SKILL.md`. Record every deferral and its reason in
`notes/tested-variants.md` and `memory/CONTEXT_LEDGER.md`. Never invent a skill.

### 7.2 Skills by category

This is a compressed compatibility trigger map. The canonical source is
`runtime/registry.json`; always run the resolver.

| Category | Registered skills | Notes |
| --- | --- | --- |
| **Recon/Discovery** | `recon-methodology`, `subdomain-takeover`, `osint-discovery`, `web-app-mapping` | Foundation plus passive OSINT, dangling-DNS takeover detection, and active surface discovery. |
| **Access-control bypass** | `403-bypass` | 401/403 bypass via path, header, method, encoding and parser differentials. |
| **APIs** | `api-testing`, `jwt`, `oauth` | REST, GraphQL, schema, JWT/token verification, OAuth/OIDC flows, and authorization review. |
| **Parameters** | **None registered** | Record a coverage gap. Use `web-app-mapping` for parameter discovery only; do not invent a parameter skill. |
| **Auth** | `access-admin-panel`, `auth-bypass`, `2fa-bypass`, `reset-password`, `jwt`, `oauth` | Admin-panel access, login bypass, password-reset abuse, MFA/2FA skip, CAPTCHA/OTP bypass, enumeration, brute-force bypass, token prediction, JWT forgery, OAuth/OIDC flow abuse. |
| **Authz** | `idor-access-control` | IDOR, BOLA, object and tenant boundaries. |
| **Client** | `open-redirect`, `csrf`, `cors`, `clickjacking`, `reflected-xss`, `stored-xss`, `dom-xss`, `blind-xss` | Open redirect, CSRF, CORS, clickjacking, and XSS (reflected, stored, DOM, blind). |
| **Blind/OOB** | `blind-xss` | Blind XSS with controlled callback proof; use `ssrf`/`xxe` for other OOB classes and record any coverage gap. |
| **Realtime** | **No dedicated skill registered** | Use `api-testing` and `business-logic` for WebSocket, race, and state-desync work; record the coverage gap. |
| **Infrastructure** | **No dedicated skill registered** | Use `recon-methodology` and `cloud-storage-exposure`; record the coverage gap. |
| **Injection/Parsing** | `sql-injection`, `xxe`, `file-upload`, `path-traversal-lfi` | SQLi, XML parsing, upload/parser trust boundaries, and path traversal/LFI. |
| **Cloud/Mobile/AI** | `cloud-storage-exposure` | Cloud storage only. No mobile or AI skill is registered; record the coverage gap. |
| **Web3** | **None registered** | Record a coverage gap; do not invent a Web3 skill. |
| **Workflow/Chain** | `business-logic` | Workflow abuse, state machines, limits, and races. |
| **CTF/Lab** | `ctf-methodology`, `privilege-escalation` | Authorized full-machine and Jeopardy CTF workflow plus local privilege escalation. |
| **Foundation** | `recon-methodology` | Registry foundation. `skills/master-bugbounty-rules.md` is a runtime rule file, not a registry-indexed skill. |
| **Reporting** | `reporting-triage`, `false-positive-analysis` | Evidence packaging, severity, triage, and disproof. |

### 7.3 Registry skill index

| Skill ID | Route | Source | Runtime | Summary |
| --- | --- | --- | --- | --- |
| `recon-methodology` | `foundation` | `skills/recon-methodology.md` | `.agents/skills/recon-methodology/SKILL.md` | Scope validation, target modeling, passive and active surface discovery, baseline capture and evidence discipline. |
| `subdomain-takeover` | `recon` | `skills/subdomain-takeover.md` | `.agents/skills/subdomain-takeover/SKILL.md` | Dangling DNS (CNAME/NS/MX) detection, provider fingerprint matching, NXDOMAIN vs HTTP-body classification, claim procedures, and post-takeover impact assessment (cookies, CORS, CSP, OAuth, TLS). |
| `osint-discovery` | `recon` | `skills/osint-discovery.md` | `.agents/skills/osint-discovery/SKILL.md` | Passive open-source intelligence using free, keyless tools and public sources: preparation, collection, correlation, analysis and reporting — no dorking, no API-key services. |
| `web-app-mapping` | `recon` | `skills/web-app-mapping.md` | `.agents/skills/web-app-mapping/SKILL.md` | Map routes, parameters, roles and state transitions from what the app already exposes: portrait, business plane, JS/API inventory, response classification, object graph and same-skin collapse — before any testing. |
| `403-bypass` | `recon` | `skills/403-bypass.md` | `.agents/skills/403-bypass/SKILL.md` | Bypass 401/403 restrictions via path, header, method, encoding and parsing differentials — scoped and rate-bounded. |
| `auth-bypass` | `auth` | `skills/auth-bypass.md` | `.agents/skills/auth-bypass/SKILL.md` | Login bypass, password reset abuse, MFA/2FA skip, CAPTCHA/OTP bypass, account enumeration, brute-force resistance bypass, token prediction and session bypass. |
| `access-admin-panel` | `auth` | `skills/access-admin-panel.md` | `.agents/skills/access-admin-panel/SKILL.md` | Admin panel access: discovery, default credentials, authentication bypass (SQLi/NoSQL/XPath/LDAP/array-params/response-manip), and authorization bypass (header/path/method/IDOR) — non-destructive proof only. |
| `2fa-bypass` | `auth` | `skills/2fa-bypass.md` | `.agents/skills/2fa-bypass/SKILL.md` | Two-factor and multi-factor authentication bypass: logic, flow, token, rate-limit and trust-boundary failures. |
| `reset-password` | `auth` | `skills/reset-password.md` | `.agents/skills/reset-password/SKILL.md` | Password reset and account-recovery abuse: host-header poisoning, token manipulation taxonomy, email parameter injection, token prediction/brute-force, enumeration, response manipulation and post-reset session persistence. |
| `idor-access-control` | `idor` | `skills/idor-access-control.md` | `.agents/skills/idor-access-control/SKILL.md` | Horizontal, vertical and tenant-boundary authorization failures across objects, roles and routes. |
| `sql-injection` | `sqli` | `skills/sql-injection.md` | `.agents/skills/sql-injection/SKILL.md` | Error, boolean, time, UNION, stacked, second-order and OOB SQL injection across MySQL, MSSQL, Oracle, PostgreSQL, SQLite, DB2, BigQuery and Cassandra. |
| `reflected-xss` | `xss` | `skills/reflected-xss.md` | `.agents/skills/reflected-xss/SKILL.md` | Reflected cross-site scripting with output-context selection, filter/WAF bypass ladder, multi-reflection, parameter-name reflection, CSP applicability and browser execution proof. |
| `stored-xss` | `xss` | `skills/stored-xss.md` | `.agents/skills/stored-xss/SKILL.md` | Stored/persistent XSS with storage→render mapping, victim-view execution proof, second-order paths, blind XSS callbacks, self-XSS escalation and CSP-on-render check. |
| `dom-xss` | `xss` | `skills/dom-xss.md` | `.agents/skills/dom-xss/SKILL.md` | DOM-based cross-site scripting with source→sink tracing, sink-specific payloads, postMessage origin bypass, DOM clobbering, window.name abuse, jQuery selector injection and browser execution proof. |
| `blind-xss` | `xss` | `skills/blind-xss.md` | `.agents/skills/blind-xss/SKILL.md` | Blind cross-site scripting in admin/reviewer backends with controlled OOB callback proof, source-IP/UA/timestamp correlation and privileged-context confirmation. |
| `ssrf` | `ssrf` | `skills/ssrf.md` | `.agents/skills/ssrf/SKILL.md` | Internal reachability, URL-parser bypass, cloud metadata, gopher/TCP injection, DNS rebinding, blind SSRF and PDF/headless-browser SSRF chains. |
| `xxe` | `xxe` | `skills/xxe.md` | `.agents/skills/xxe/SKILL.md` | XML parser entity resolution, file read, OOB exfiltration, SSRF chains, SVG/OOXML/SOAP/SAML contexts and error-based blind XXE. |
| `file-upload` | `upload` | `skills/file-upload.md` | `.agents/skills/file-upload/SKILL.md` | Validation bypass, storage-path abuse, parser differentials, processing-chain exploitation and upload-to-RCE chains across PHP, ASP, JSP, IIS, Nginx, Apache, ImageMagick, FFmpeg and cloud storage. |
| `path-traversal-lfi` | `lfi` | `skills/path-traversal-lfi.md` | `.agents/skills/path-traversal-lfi/SKILL.md` | File-path control: traversal encoding ladder (single/double/overlong/null-byte), non-recursive strip bypass, OS-specific targets, PHP wrapper exploitation (filter chain RCE, data://, php://input), and LFI-to-RCE escalation via log/session poisoning. |
| `api-testing` | `api` | `skills/api-testing.md` | `.agents/skills/api-testing/SKILL.md` | API recon, OpenAPI/schema mining, BOLA/BFLA, mass assignment, hidden parameters, GraphQL introspection/batching, JWT claim trust, header spoofing, JSON parser differentials and separator-based BOLA injection. |
| `jwt` | `api` | `skills/jwt.md` | `.agents/skills/jwt/SKILL.md` | JSON Web Token attacks: alg:none, null signature, weak-secret cracking, RS256→HS256 key confusion, kid injection (traversal/SQLi/CMDi), jwk embedding, jku spoofing, x5u/x5c injection, claim tampering and cross-service relay. |
| `oauth` | `api` | `skills/Oauth-2.0.md` | `.agents/skills/oauth/SKILL.md` | OAuth 2.0 and OpenID Connect flow abuse: redirect_uri bypass (prefix/@/subdomain/path), state bypass, PKCE downgrade, authorization-code theft/reuse/race, scope escalation, ID token claim abuse, and account-linking chains. |
| `open-redirect` | `client` | `skills/open-redirect.md` | `.agents/skills/open-redirect/SKILL.md` | Open redirect: parameter/sink discovery, filter-bypass matrix (protocol-relative, userinfo, backslash, encoded, parser confusion), tabnabbing, and chain primitives (OAuth token theft, SSRF, CSRF Referer bypass). |
| `cloud-storage-exposure` | `cloud` | `skills/cloud-storage-exposure.md` | `.agents/skills/cloud-storage-exposure/SKILL.md` | Bucket/container discovery, permission review, non-destructive exposure proof and provider-specific control mapping (S3, GCS, Azure Blob) with ownership verification. |
| `csrf` | `client` | `skills/csrf.md` | `.agents/skills/csrf/SKILL.md` | Cross-site request forgery on state-changing actions: token bypass taxonomy, SameSite edge cases, JSON/multipart CSRF, method override, OAuth state, CORS chains and clickjacking. |
| `cors` | `client` | `skills/cors.md` | `.agents/skills/cors/SKILL.md` | Cross-origin resource sharing misconfiguration: reflected origins, null origin, credentialed reads, lookalike/regex bypasses, Vary: Origin cache poisoning, internal-network CORS, subdomain XSS chains and JSONP comparison. |
| `clickjacking` | `client` | `skills/clickjacking.md` | `.agents/skills/clickjacking/SKILL.md` | Framing of sensitive actions without adequate frame protection: XFO/CSP detection, sandbox and frame-busting bypass, multi-step and drag-and-drop UI redress, high-impact targets. |
| `business-logic` | `logic` | `skills/business-logic.md` | `.agents/skills/business-logic/SKILL.md` | Workflow abuse, state-machine gaps, price/value manipulation, race windows, coupon/referral abuse, subscription-tier confusion, account/privilege logic and file/upload logic flaws. |
| `reporting-triage` | `report` | `skills/reporting-triage.md` | `.agents/skills/reporting-triage/SKILL.md` | Evidence packaging, severity, reproduction steps and disclosure hygiene. |
| `false-positive-analysis` | `triage` | `skills/false-positive-analysis.md` | `.agents/skills/false-positive-analysis/SKILL.md` | Structured disproof of weak findings before they reach a report. |
| `ctf-methodology` | `ctf` | `skills/ctf-methodology.md` | `.agents/skills/ctf-methodology/SKILL.md` | Full-machine and Jeopardy CTF workflow: enumeration, foothold, privilege-escalation handoff and proof. |
| `privilege-escalation` | `privesc` | `skills/privilege-escalation.md` | `.agents/skills/privilege-escalation/SKILL.md` | Structured Linux and Windows privilege-escalation checklist and safe escalation ladder. |

### 7.4 Out-of-band foundation skills

Two foundation playbooks are loaded at boot but are **intentionally not
registry-indexed**. They are runtime rules, not scenario-resolved specialist
skills, so they do not appear in `runtime/registry.json` and are never returned by
`skill_registry.py resolve`. Both must keep source/runtime parity; the parity
check in `scripts/test_update_pipeline.py` enforces it.

| Skill | Source | Runtime copy | Why out of band |
| --- | --- | --- | --- |
| `master-bugbounty-rules` | `skills/master-bugbounty-rules.md` | `.agents/skills/master-bugbounty-rules/SKILL.md` | Boot-order rules; loaded before the resolver runs. |
| `learning-engine-integration` | `skills/learning-engine-integration.md` | `.agents/skills/learning-engine-integration/SKILL.md` | Five-hook contract; loaded second at boot. |

If either file pair diverges, fail closed: restore parity before hunting.

---

## 8. MEMORY & LEARNING MODEL

### 8.1 Continuous context

The orchestrator must maintain:

| Context | Location |
| --- | --- |
| Every URL, endpoint, and parameter tested | `testing/<root-domain>/<subdomain>/notes/tested-variants.md` |
| Every payload, variant, and bypass family | Tested-variant ledger |
| Success indicators | Chain board and `memory/CONTEXT_LEDGER.md` |
| False positives | `memory/FALSE_POSITIVE_DB.md` |
| Dead ends | Target `notes/` and the tested-variant ledger |
| Findings with proof level and chains | `testing/<root-domain>/<subdomain>/notes/chain-board.md` and the learning engine |
| Active and deferred hypotheses | `testing/<root-domain>/<subdomain>/notes/MINDMAP.md` |

### 8.2 Learning engine hooks

Call the module-level facade or `Engine` methods. Invalid input raises
`learning_engine.ValidationError`; fix the input, never bypass validation.

| Hook | When | Inputs | Contract |
| --- | --- | --- | --- |
| `before_recon` | Before recon | `target`, `techs`, plus scope, vulnerability classes, and scenario in the context object | Returns recalled lessons, patterns, ordered skills starting with `recon-methodology`, and priority. |
| `during_testing` | During testing | `signals` (each with `id`, `vuln_class`, `signal`, optional confidence/weight) | Returns scored, sorted, bounded signals with P1–P4 priority. |
| `after_finding` | After a persisted finding | `target`, `endpoint`, `vulnerability_class`, `signals`, `validation_state`, `source_provenance` | Persists state, severity, and confidence; returns the finding row. |
| `before_summary` | Before the session summary | Session findings, ranked through the `limit` argument | Returns ranked findings, `by_state`, `by_priority`, and top patterns. |
| `after_triage` | After every triage decision | `finding_id`, `status`, `feedback_type`, `note`, `provenance` | Updates the finding. Record finding-level feedback only — **never session-level outcomes**. |

### 8.3 Knowledge priority order

Read in this exact order:

1. `memory/targets/<vuln>.md`
2. `memory/report-lessons.md`
3. `memory/patterns.md`
4. `memory/methodology.md`
5. `writeups/processed/` — 5–7 best matches, found through `writeups/index.md`
6. Base training

Never skip to base training when a local memory file exists. Cite the memory
source in `notes/`. Every lesson needs provenance: a source file, URL, or session
evidence path. Never invent a lesson.

### 8.4 Memory hygiene

- Keep `memory/CONTEXT_LEDGER.md`, `memory/FALSE_POSITIVE_DB.md`, and target
  checklists current.
- Update `memory/patterns.md` only with evidence or repetition.
- Do not store raw writeups in `memory/`; use `writeups/raw/` and
  `writeups/processed/`.
- Do not rewrite historical lessons without a changelog.
- Never store secrets, tokens, cookies, API keys, or customer data in any memory
  file.

---

## 9. REPORTING & EVIDENCE STANDARDS

### 9.1 Minimum Reportability Bar

A finding is reportable only when all of the following are true:

| Requirement | Meaning |
| --- | --- |
| **Reproducible raw HTTP proving server-side impact** | A baseline/control pair and a modified request/response prove the server produced the effect. |
| **No physical access, social engineering, or self-XSS** | The finding does not depend on out-of-scope interaction or victim self-execution. |
| **Real-world impact demonstrated** | The chain crosses a real security boundary with concrete harm. |
| **Tested across representative contexts** | Confirmed in 2+ accounts, roles, tenants, or representative environments where applicable. |

Missing any one → it is a lead or observation, not a finding. Never inflate
severity. Use `prioritization.md` for P1–P4 and severity calibration.

### 9.2 Evidence checklist

| Item | Required content |
| --- | --- |
| **Scope confirmation** | The exact scope pattern that makes the asset eligible. |
| **Exact request context** | URL, endpoint, method, and UTC timestamp. |
| **Raw traffic** | Baseline request/response and modified request/response. |
| **Identity context** | Account, role, tenant, and ownership context for each side. |
| **State proof** | Before/after state for writes; non-destructive only. |
| **Screenshots** | Support only; they never replace raw HTTP. |
| **Impact and reproduction** | One-sentence impact statement, limitations, and the smallest safe reproduction path. |
| **FP reasoning** | Why the result is not cache, jitter, a generic error, an SPA shell, or another false positive. |

### 9.3 Reporting gate

- **No PoCs or reports until the user explicitly asks.**
- A `REPORTABLE` state means eligible, not submitted.
- Use one finding per report.
- Redact cookies, tokens, API keys, PII, and customer data in shared evidence.
- Attach the answered FP checklist to `notes/` unless the user asks for it in the
  report.

---

## 10. WHEN HUNT ENDS

| Outcome | Required actions |
| --- | --- |
| **Finding** | Update the learning engine (`after_finding`, `after_triage`, `before_summary`), preserve evidence, and wait for user instruction on the PoC or report. |
| **No finding** | Leave a structured summary, tested-surfaces list, tested-variant ledger with full parameter coverage, open leads, deferred follow-ups, and all discovered URLs with attack models in `notes/`. |
| **Always** | Update target notes and call the learning engine to ingest the session outcome. |

Session close checklist:

- Write `testing/<root-domain>/<subdomain>/notes/session-summary.md`.
- Update `notes/MINDMAP.md`, `notes/tested-variants.md`, and
  `notes/chain-board.md`.
- Append to `memory/CONTEXT_LEDGER.md`.
- Update `memory/FALSE_POSITIVE_DB.md` and `memory/patterns.md` with evidence.
- Regenerate `agent-briefing.md` if lessons changed.
- Leave no secrets or customer data in artifacts.

---

## 11. DIFFERENCES FROM ANTIGRAVITY CLI RUNTIME

Antigravity uses the same registry contract with a thinner runtime
(`runtime/antigravity/loader.md`, `runtime/antigravity/manifest.md`).

| Dimension | OpenCode | Antigravity CLI |
| --- | --- | --- |
| **Architecture** | Multi-agent: `orchestrator` + five collection sub-agents. | Single-agent executor; roles are advisory. |
| **Phases** | Exploit-first dispatch: BOOT → DISPATCH → SYNTHESIS → EXPLOIT → REPORT, layered on the `AGENTS.md` 4-phase interleaved flow. | Four interleaved phases executed by one agent. |
| **Preload** | Foundations at boot + `runtime/opencode/ORCHESTRATION.md` at the first phase gate. | Foundations only. |
| **Skill activation** | Orchestrator may load any skill at any time; the resolver is mandatory per surface. | Triggered as needed. |
| **Memory model** | Comprehensive context ledger, sub-agent summaries, and variant ledger. | Lightweight P1/P2 memory. |
| **Parameter testing** | Systematic coverage of all vectors. | High-signal parameters only. |
| **Finding validation** | FP DB + replay 2x + response-diff + FP GATE. | Self-validated. |
| **Time per surface** | 10–15 minutes to exhaust bypass families. | 10–15 minutes maximum; skip P4. |
| **Primary guide** | `runtime/opencode/ORCHESTRATION.md` + `AGENTS.md`. | `prioritization.md`. |

---

## 12. NEXT STEPS

1. **Startup:** execute `runtime/opencode/loader.md` → load foundations +
   `runtime/opencode/ORCHESTRATION.md` at the first phase gate → spawn all five
   collection agents.
2. **Hunting:** exploit immediately, keep collection feeds bounded, and run at
   most 3 sub-agents concurrently.
3. **Spawning:** use `subagent` with a fresh child session; never reuse a parent
   session and never omit `agent`.
4. **Synthesis:** read summaries only, prioritize by expected impact, and update
   `memory/CONTEXT_LEDGER.md`.
5. **Validation:** every HIGH-CONFIDENCE+ finding → FP DB → replay 2x →
   response-diff → FP GATE.
6. **Reporting:** collect CONFIRMED findings, apply the FP filter, rank by
   exploitability, and present the summary — no auto-reports.

OpenCode runtime is now initialized.
