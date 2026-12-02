---
description: Exploit-first scope-safe bug bounty discovery and attack-surface prioritization
agent: build
---

# /recon — Exploit-First Scope-Safe Discovery

Target or notes:
$ARGUMENTS

## Mandates

- Follow `AGENTS.md` and `prioritization.md` in full.
- Use minimum-viable recon: find an authorized high-value surface, then enter the exploit loop immediately.
- Never build an inventory without testing it. Collection is not completion.
- Scope-safe: no brute force, DoS, credential abuse, destructive actions, or third-party data access.
- Browser mandate: use `chrome-devtools-mcp` and Chrome DevTools TOGETHER for every web interaction; never one without the other.

## Common Contract

1. Read `agent-briefing.md` first.
2. Verify `python3 scripts/skill_registry.py check`.
3. Run `scripts/runtime_preflight.py` with `--mode recon`; stop on any gate failure.
4. Resolve the scenario and load every returned skill.
5. Enforce the artifact path rule; never write to the project root.
6. Run the FP gate from `AGENTS.md` §7 before any claim.

## Artifact Path Rule

- Write only under `testing/<root-domain>/<subdomain>/`; use `_root` when the target equals the root domain.
- Allowed folders: `notes`, `requests`, `responses`, `screenshots`, `scripts`, `scans`, `wordlists`, `urls`, `subdomains`, `evidence`, `reports`.
- Never write to the project root. `logs/` is for runtime logs only.

## Scope Lock

- Exact host first. Every request maps to an allowed scope pattern.
- Fuzz only label permutations inside the supplied hostname (`docs-FUZZ.<host>`). Never `FUZZ.<root>` or `*.<root>` without written approval.
- Stay on the supplied target; treat other hosts as passive context until preflight passes for them.
- Record every scope decision in `notes/scope-decisions.md` before sending the request.

## Required Startup

1. Read `agent-briefing.md`, `memory/report-lessons.md`, `memory/patterns.md`, and `memory/methodology.md`.
2. Verify `python3 scripts/skill_registry.py check`.
3. Run preflight:

```bash
python3 scripts/runtime_preflight.py \
  --target "<exact target>" --root-domain "<root>" \
  --scope "<scope-patterns>" \
  --scenario "<recon surface>" --mode recon \
  --workspace "$PWD" --ensure-session
```

`$PWD` is the repository root; preflight creates `testing/<root-domain>/<subdomain>/`.

4. Resolve with `python3 scripts/skill_registry.py resolve --scenario "<target> <tech>" --mode recon --paths-only` and load every returned skill.
5. After fingerprinting, call the learning engine and record the plan:

```python
from learning_engine import before_recon
before_recon({"target": "<host>", "technologies": ["<tech>"], "scenario": "<surface>"})
```

Record the returned lessons, patterns, and priority in `notes/recon-plan.md`.

## Recon Skill Stack

Load the boot foundation files first, then the registered skills in order:

- Boot foundations (not registry-indexed): `skills/master-bugbounty-rules.md` and `.agents/skills/learning-engine-integration/SKILL.md`.
- Registry skills: load from `skills/<skill>.md` and `.agents/skills/<skill>/SKILL.md`.

| Layer | Registered skills |
| --- | --- |
| Workflow | `recon-methodology`, `web-app-mapping` |
| Discovery | `osint-discovery`, `subdomain-takeover`, `web-app-mapping` |
| JavaScript | `web-app-mapping`, `api-testing` |
| Redirects | `open-redirect`, `web-app-mapping` |
| Admin panels | `access-admin-panel`, `web-app-mapping` |
| Reasoning | `business-logic`, `false-positive-analysis` |
| Output | `reporting-triage` |

`runtime/registry.json` stays authoritative. If a listed path is missing, fail closed, record the gap in `notes/`, and use the registry-resolved equivalent.

## Workflow

### Step 1 — Passive Recon

1. Collect Wayback URLs, certificate-transparency entries, and passive subdomains.
2. Resolve and scope-filter every host before any request.
3. Record hosts in `subdomains/` and URLs in `urls/`.
4. Discard anything outside the exact-host boundary.

### Step 2 — Tech Fingerprint

1. Fingerprint server, framework, auth, CDN, and WAF.
2. Capture one baseline request/response per live surface.
3. Save baselines under `requests/` and `responses/`.
4. Record the fingerprint in `notes/tech-fingerprint.md`.

### Step 3 — Pick and Test the Highest-Value Surface

1. Rank surfaces by impact: auth, tenant boundary, object access, upload, URL fetcher, payment/workflow.
2. Pick the top surface and test it immediately.
3. Capture the baseline, run one safe controlled variant, and diff the response.
4. Record the variant in `notes/tested-variants.md`.

### Step 4 — Expand the Exploit Path

1. Analyze JavaScript bundles and source maps for endpoints, parameters, roles, and sinks.
2. Run tech-aware fuzzing in `AGENTS.md` §3.5 order; wordlists last.
3. Chain adjacent weaknesses on the chain board instead of collecting more endpoints.

### Step 5 — Bug-Class Loop

Whenever discovery hits a bug class:

1. Run `python3 scripts/skill_registry.py resolve --scenario "<bug class> <surface>" --mode recon --paths-only`.
2. Load every matching skill.
3. Test the surface before collecting more data.
4. Record the result and the next untested variant.

## Output Structure

1. Target and scope assumptions.
2. Tech fingerprint.
3. Prioritized attack surfaces.
4. Safe validation steps already performed.
5. Evidence paths and evidence still needed.
6. Recommended next commands.
