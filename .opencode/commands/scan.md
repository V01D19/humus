---
description: Normal bug bounty scan triage
agent: build
---

# /scan — Normal Bug Bounty Scan Triage

Target or notes:
$ARGUMENTS

## Mandates

- Follow `AGENTS.md` and `prioritization.md` in full.
- Use every relevant skill from `runtime/registry.json`; start with `skills/master-bugbounty-rules.md` and `.agents/skills/learning-engine-integration/SKILL.md`.
- Exploit-first scan policy: scan output is a lead generator, not the deliverable. After scope lock and the first usable endpoint, test immediately.
- Browser mandate: use `chrome-devtools-mcp` and Chrome DevTools TOGETHER for every web interaction; never one without the other.

## Common Contract

1. Read `agent-briefing.md` first.
2. Verify `python3 scripts/skill_registry.py check`.
3. Run `scripts/runtime_preflight.py` with `--mode scan`; stop on any gate failure.
4. Resolve the scenario and load every returned skill.
5. Enforce the artifact path rule; never write to the project root.
6. Run the FP gate from `AGENTS.md` §7 before any claim.

## Artifact Path Rule

- Write only under `testing/<root-domain>/<subdomain>/`; use `_root` when the target equals the root domain.
- Allowed folders: `notes`, `requests`, `responses`, `screenshots`, `scripts`, `scans`, `wordlists`, `urls`, `subdomains`, `evidence`, `reports`.
- Never write to the project root. Keep raw scanner output in `scans/` with tool and version.
- `logs/` is for runtime logs only.

## Scope Lock

- Exact host only. Every request maps to an allowed scope pattern.
- Fuzz only label permutations inside the supplied hostname. Never `FUZZ.<root>` or `*.<root>` without written approval.
- Stay on the supplied target; other hosts are passive context only.
- Record the scope decision in `notes/scope-decisions.md` before the first scan request.

## Required Startup

1. Read `agent-briefing.md`.
2. Read `memory/report-lessons.md`, `memory/patterns.md`, and `memory/methodology.md`.
3. Verify `python3 scripts/skill_registry.py check`.
4. Run preflight:

```bash
python3 scripts/runtime_preflight.py \
  --target "<exact target>" --root-domain "<root>" \
  --scope "<scope-patterns>" \
  --scenario "<scan surface>" --mode scan \
  --workspace "$PWD" --ensure-session
```

`$PWD` is the repository root; preflight creates `testing/<root-domain>/<subdomain>/`.

5. Resolve with `python3 scripts/skill_registry.py resolve --scenario "<target> <tech>" --mode scan --paths-only` and load every returned skill.
6. After fingerprinting, call `learning_engine.before_recon({"target": "<host>", "technologies": ["<tech>"]})` and record the returned plan in `notes/scan-plan.md`.

## Workflow

### Step 1 — Learn Before Scanning

1. Read the memory files listed above.
2. Check `testing/` for prior history on this target: notes, `MINDMAP.md`, `notes/tested-variants.md`, `notes/CONTEXT_LEDGER.md`, and existing evidence.
3. If the target was checked before, state what was tested and do not repeat it without a new hypothesis.

### Step 2 — Triage Provided Scan Results First

1. Ingest any user-provided scan output before running new scans.
2. Deduplicate by host, path, parameter, and response signature.
3. Discard informational noise and anything outside exact-host scope.
4. Convert credible results into candidate findings with the raw request/response.

### Step 3 — Recon and Fingerprint

1. Fingerprint server, framework, auth, CDN, and WAF.
2. Capture one baseline per live surface.
3. Save baselines under `requests/` and `responses/`.
4. Record the fingerprint and WAF status in `notes/`.

### Step 4 — Plan Scans and Fuzzing

1. Tech-aware paths first, app-type patterns second, wordlists last.
2. Prefer `wordlist/` and `testing/<root-domain>/<subdomain>/wordlists/` over generic SecLists.
3. Record the exact tool, wordlist, rate limit, and stop condition in `notes/scan-plan.md`.
4. Stop on 403/429 or WAF challenge; do not escalate volume.

### Step 5 — Test the First Usable Endpoint

1. Pick the highest-value usable endpoint from the scan or fingerprint.
2. Run the resolver, load the matching skills, and test it directly.
3. Capture baseline and modified request/response pairs.
4. Record the variant in `notes/tested-variants.md`.

## Conservative Rules

- No brute force, credential attacks, password spraying, or account lockout tests.
- No destructive payloads, writes to production data, or state-changing actions without approval.
- No third-party data access and no out-of-scope hosts.
- No aggressive volume; rate-limit every scanner and fuzzer.
- Never trust scanner output without manual reproduction.

## Output Structure

1. Target and scope.
2. Recon and fingerprint.
3. Scan and fuzzing plan with wordlists and rate limits.
4. Prioritized findings.
5. False-positive filtering notes.
6. Safe validation steps performed.
7. Evidence needed.
8. Recommended next commands.
