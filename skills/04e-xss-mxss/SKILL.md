---
name: xss-mxss
description: Tests sanitizer mutation-XSS (mXSS) and Trusted Types pass-through on an authorized bug bounty or penetration-test target, using version-gated published DOMPurify bypass canaries and canary-only execution proof in the operator's own browser session.
mode: active
---

# Sanitizer mXSS & Trusted Types Bypass

## Objective

Find and prove a mutation-XSS (mXSS) bypass of the target's HTML sanitizer, or a
Trusted Types policy that passes user input through unmodified, on one
authorized bug bounty or penetration-test target. A finding is proven by a
canary-only execution: a unique token that changes `document.title` or writes a
console marker in the operator's own Playwright session, reached through the
application's own input-to-render flow. Nothing is exfiltrated, nothing is sent
to an external collector, and no other user's data is touched.

This is an active, single-target skill. It runs only against a host the program
lists in scope and for which the operator has authorization for active XSS /
sanitizer testing. Do not chain into another phase.

Out of scope here: reflected / stored / DOM XSS that does not go through a
sanitizer or a Trusted Types policy (use the general XSS skill for those);
prototype pollution used to weaken a sanitizer's configuration, except for
the conditional local check in `mx.4` (operator's own session only, against
the target's own sanitizer config surface; no `__proto__` payload is sent to
the server and no shared state is polluted); markdown-renderer, SVG-upload, OAuth
`redirect_uri`, and postMessage XSS; any payload that exfiltrates cookies,
tokens, or `localStorage`, fetches an external collector, keylogs, writes to
another user's data, creates an admin account, or socially engineers a real
admin. No payout tiers, no Burp / DOM Invader dependency, no IMDS chaining, no
CI/CD, Kubernetes, or Jupyter hunting.

## Rules of engagement

Read `AGENTS.md` first. `AGENTS.md` §1 says discovery is read-only and forbids
exploiting, fuzzing, brute-forcing, and bypassing authentication. This skill is
an **active** skill by design, so it may run only as a narrow, documented
exception to that rule, and only when all of the following hold:

- Authorization is a precondition. Record the program name, the in-scope entry,
  and the policy clause that permits active XSS / sanitizer testing in `mx.1`
  (`workspace/<target>/analyzed/xss-mxss/scope.md`) before sending any active request. If any is
  missing, or the policy forbids active XSS testing, stop and ask. A general
  "testing authorized" clause is not enough: the clause must cover active
  injection testing.
- Stay inside the listed scope and the policy's exclusions. The host must match
  the scope entry exactly. Out-of-scope hosts, uncovered wildcards, and
  third-party services are off limits.
- Refuse `localhost`, RFC-1918, link-local, and metadata hosts
  (`169.254.169.254`, `metadata.google.internal`) unless the host is explicitly
  listed in `scope.md`. The probe script enforces this and exits without
  sending a request.
- Bounded requests: default 80 requests per run, hard cap 300. More than 120
  requests requires `--confirm-authorized`. Count one page load plus one unit
  per canary test (each `<img src=x>` canary issues one harmless 404 GET).
- Rate: default 2 requests/second. `--rate 0` is rejected. Never raise the rate
  above the program's stated limit.
- Stop at the first lockout, `429`, or CAPTCHA signal. Record the control as
  working and stop; do not attempt to defeat it, rotate IPs, or solve, purchase,
  or outsource CAPTCHAs.
- Stop at the first confirmed execution per surface. Continued canaries after a
  hit add risk without adding evidence.
- Canary-only payloads: the only execution primitive is a unique run token that
  changes `document.title` or writes a console marker in the operator's own
  Playwright session. No cookie / `localStorage` / token exfiltration, no
  `fetch()` to an external collector, no keylogging, no payload that writes to
  another user's data. Payloads ship as data files under `payloads/`; do not
  improvise exfiltration payloads.
- Use only inputs and content the operator owns (the operator's own test
  account, the operator's own draft / comment / profile field). Never submit a
  canary into a field that another user will render, and never ask or trick a
  real admin or user into opening a link.
- Treat cookies, tokens, and secrets as sensitive: write results at mode `0600`
  under `workspace/<target>/`, never print them in chat, logs, or reports, and
  never replay them against another host.
- Log redacted counts and booleans. Do not paste response bodies, cookies,
  tokens, sanitized-output blobs, or payload bodies into the log, chat, or
  report; record paths and counts only.
- Report through the program's channel, never publicly, and follow its
  disclosure timeline.

## Inputs

- `<target>`: authorized lowercase hostname, for example `app.example.com`.
- Base URL in scope, for example `https://app.example.com`.
- `workspace/<target>/` with Phase 02 outputs: `analyzed/` JS bundles,
  `analyzed/extracted/routes.txt`, `analyzed/extracted/parameters.txt`,
  `analyzed/findings/outdated_libraries.md`,
  `reports/js_audit_summary.md`; and a Phase 03 session from
  `03-login-process` if an authenticated render surface is needed.
- Playwright + Chromium; Python 3 standard library + `requests`.

Tooling check (redirect to the phase log):

```bash
BASE="workspace/app.example.com"
/usr/bin/mkdir -p "$BASE/logs" "$BASE/analyzed/xss-mxss" "$BASE/reports"
{
  /usr/bin/python3 -c 'import playwright; print("playwright ok")'
  /usr/bin/python3 -c 'import requests; print("requests", requests.__version__)'
  /usr/bin/command -v curl
} >> "$BASE/logs/04e-xss-mxss.log" 2>&1
```

If a tool is missing, record the failure, use the documented fallback, and never
install silently.

## Read first

1. `AGENTS.md`
2. `workspace/<target>/checklist.md` (existing items only; do not overwrite)
3. `workspace/<target>/analyzed/xss-mxss/scope.md` if it already exists (program, scope, policy
   clause)
4. `workspace/<target>/analyzed/findings/outdated_libraries.md` and
   `workspace/<target>/reports/js_audit_summary.md` if present
5. `workspace/<target>/analyzed/extracted/routes.txt` and
   `workspace/<target>/analyzed/extracted/parameters.txt` if present

## Output contract

| Path | Contents |
| --- | --- |
| `workspace/<target>/analyzed/xss-mxss/scope.md` | Program, scope entry, policy clause, run canary token |
| `workspace/<target>/analyzed/xss-mxss/fingerprint.json` | Sanitizer name + exact version + version source, CSP, Trusted Types enforcement, policies found, re-contextualization sinks, CSP bypass sub-check verdicts (`csp_bypass_checks`) |
| `workspace/<target>/analyzed/xss-mxss/gate.json` | Version-gate decision per the table in `mx.3`, canary groups to run |
| `workspace/<target>/analyzed/xss-mxss/canary-results.json` | Per-canary sanitized output, post-render mutation, execution boolean, mode `0600`; round-trip results (`round_trip_results`) and sanitizer-config-weakening result (`config_weakening`) where run |
| `workspace/<target>/analyzed/xss-mxss/trusted-types.tsv` | Policy name, callback, pass-through verdict, sink reachability |
| `workspace/<target>/analyzed/xss-mxss/replay.json` | Clean-replay evidence for the one confirmed canary, or the kill-list reason |
| `workspace/<target>/reports/xss-mxss-summary.md` | Findings, evidence paths, limitations |
| `workspace/<target>/logs/04e-xss-mxss.log` | Redacted operational log |
| `workspace/<target>/checklist.md` | Appended `mx.1`–`mx.6` items |

Checklist items are prefixed `mx.` so they never collide with other phases.

## Scripts

| Script | Purpose |
| --- | --- |
| `scripts/probe_mxss.py` | Playwright prober: fingerprints the live sanitizer / Trusted Types state, runs version-gated canaries from `payloads/mxss.txt` in the target's own page context, records sanitized output and post-render mutation, tests Trusted Types pass-through; `--round-trip` adds the innerHTML round-trip renormalization test, `--check-config-weakening` adds the conditional sanitizer-config-weakening check (operator's own session only); rate-limited, scope-gated, results at mode `0600` |

Read its `--help` before use. It never prints secrets or response bodies.

## Canary design

One run token per run, for example `humus-mxss-7f3a91c2`. Record it in
`scope.md` and pass it as `--canary`. Never reuse a token across targets or
runs; a token that appears anywhere else is not this run's proof.

- Execution means exactly one of: `document.title` equals the run token, or a
  console message containing the run token is observed, in the operator's own
  Playwright session.
- Payloads use `onerror=document.title='__CANARY__'` (script substitutes the
  run token for `__CANARY__`). The mutation structure of each canary is taken
  verbatim from the published advisory; only the execution primitive
  (`alert(1)` in the originals) is replaced with the canary, because the test
  is whether the parser mutates, not whether an alert fires.
- A canary that fires only because the prober assigned sanitized output to
  `innerHTML` by hand is a **primitive**, not a finding. It becomes a finding
  only after `mx.6` replays it through the application's own input-to-render
  flow (see the kill-list).

## Version table (DOMPurify mXSS — re-verify before citing)

DOMPurify ships frequent security releases. This table is a floor, not a
ceiling: **re-verify every row against the Cure53 advisory list
(`github.com/cure53/DOMPurify/security/advisories`) before citing or testing**,
and check whether a newer advisory covers the pinned version. Treat an unknown
or newer version as "check current advisory, do not assume vulnerable". Never
run a version-gated canary against a version the current advisory says is
patched.

| Sanitizer | Vulnerable versions | Advisory / CVE | Advisory date | Bypass | Fixed in |
| --- | --- | --- | --- | --- | --- |
| DOMPurify | `<3.1.3` (2.x line: `<2.5.0`) | CVE-2024-47875 / GHSA-gx9m-whjm-85jf | 2024-10 | Nesting-based mXSS (IcesFont via Cure53); deep-nesting variant works across Chromium, Firefox, Safari | 3.1.3 / 2.5.0 |
| DOMPurify | Check the advisory for the exact fixed release for the target's major line | CVE-2024-45801 / GHSA-mmhx-hmjr-r674 | 2024-10 | Depth-bypass family; weakened when prototype pollution alters the sanitizer config (this skill does not pollute config — see Limitations) | Per advisory |
| DOMPurify | `<3.3.2` | CVE-2026-65914 / GHSA-h8r8-wccr-v5f2 | 2026-03-27 | mXSS via re-contextualization (Fluid Attacks): sanitized output reinserted via `innerHTML` into a `script`, `xmp`, `iframe`, `noembed`, `noframes`, or `noscript` wrapper mutates on the second parse | 3.3.2 |
| DOMPurify | 3.2.1, non-default config only | Yaniv Nizry write-up, Dec 2024 (no CVE) | 2024-12 | `is`-attribute bypass; applies only when `ALLOWED_ATTR` contains `'is'` and `CUSTOM_ELEMENT_HANDLING` is configured — confirm the target's actual config in `mx.2` first | Per advisory |
| sanitize-html / bleach / other sanitizers | — | — | — | No version-gated bypass in this skill. Record name + version in `mx.2`; do not run DOMPurify canaries against them | — |

## Phase steps

### mx.1 Initialize, confirm scope, load prior evidence

- [ ] `mx.1` Initialize workspace, confirm authorization, load prior evidence
  - Normalize `<target>`; reject `/`, `..`, whitespace, and shell metacharacters.
  - Require the workspace to be exactly `workspace/<target>`.
  - Record the program name, scope entry, and the policy clause permitting
    active XSS / sanitizer testing in `workspace/<target>/analyzed/xss-mxss/scope.md` before
    sending an active request. If any is missing, stop and ask.
  - Confirm the host matches the scope entry exactly; refuse
    localhost / RFC-1918 / link-local / metadata hosts unless explicitly
    listed in `scope.md`.
  - Generate one run canary token and record it in `scope.md`.
  - Create `analyzed/xss-mxss/`, `reports/`, and `logs/` if absent.
  - Append the `mx.1`–`mx.6` items only if `mx.1` is not already present.
  - Read prior routes, parameters, JS findings, and outdated-library pins;
    list candidate sanitizer / render surfaces without requesting them yet.
  - artifact: `workspace/<target>/analyzed/xss-mxss/scope.md`
  - log: `workspace/<target>/logs/04e-xss-mxss.log`

```bash
TARGET="app.example.com"          # replace with the authorized target
BASE_URL="https://app.example.com" # replace with the in-scope base URL
BASE="workspace/$TARGET"
CANARY="humus-mxss-$(/usr/bin/head -c 4 /dev/urandom | /usr/bin/od -An -tx1 | /usr/bin/tr -d ' \n')"
LOGLINE="$(/usr/bin/date -u +%FT%TZ) phase=04e skill=xss-mxss target=$TARGET"
/usr/bin/mkdir -p "$BASE/logs" "$BASE/analyzed/xss-mxss" "$BASE/reports"
/usr/bin/printf '%s step=mx.1 scope=recorded base=%s canary=%s\n' "$LOGLINE" "$BASE_URL" "$CANARY" \
  >> "$BASE/logs/04e-xss-mxss.log"
```

Candidate surfaces to collect from prior evidence, without probing yet:

- sanitizer names and version pins from `analyzed/` and
  `analyzed/findings/outdated_libraries.md`
- `DOMPurify.sanitize(`, `sanitize-html`, `bleach`, `trustedTypes.createPolicy`
  call sites and their file/line evidence
- `innerHTML` / `outerHTML` / `insertAdjacentHTML` / `document.write` /
  `dangerouslySetInnerHTML` / `v-html` sinks and what data reaches them
- rich-text, comment, profile, ticket, and markdown-rendering inputs whose
  output is rendered as HTML to another view

### mx.2 Live sanitizer fingerprint + version pin

Pin the sanitizer before testing anything against it. A version guessed from a
CDN major line or a stale `package.json` is not a pin.

- [ ] `mx.2` Fingerprint the live sanitizer, pin its exact version, record CSP and Trusted Types state
  - Static: grep `analyzed/` for `dompurify`, `DOMPurify.sanitize(`,
    `sanitize-html`, `bleach`, `trustedTypes.createPolicy`, and version pins;
    cross-check `analyzed/findings/outdated_libraries.md`.
  - Live headers: one `GET` on the base URL; record the `Content-Security-Policy`
    header verbatim by directive (note `require-trusted-types-for 'script'`,
    a `trusted-types` directive listing policy names, `script-src`, and
    whether the policy is `report-only`), plus any script `src` carrying a
    sanitizer version (`dompurify@x.y.z`).
  - Live in-page: run the prober in fingerprint mode against one page that
    loads the sanitizer; record `DOMPurify.version` (or the bundle's embedded
    version string), whether `window.trustedTypes` exists, and whether a
    `defaultPolicy` is present. If the page does not load the sanitizer, record
    that and pick the page that does from the Phase 02 evidence.
  - Record every Trusted Types policy name found in JS, its `createHTML` /
    `createScript` / `createScriptURL` callback shape, and whether each callback
    returns its input unchanged (pass-through), sanitizes, or returns a constant.
  - Record re-contextualization sinks: any code that assigns sanitized output
    into a `script`, `xmp`, `iframe`, `noembed`, `noframes`, or `noscript`
    wrapper via `innerHTML`.
  - CSP bypass sub-checks (conditional on the recorded CSP; the prober writes
    them to `fingerprint.json` under `csp_bypass_checks`). Each class is an
    observation, never a finding, until `mx.6` clean replay shows a canary
    execution through the application's own flow. These sub-checks do not
    authorize any canary the version gate in `mx.3` has not authorized, and
    they do not weaken that gate. Nonce reuse and base-uri appear in more
    than one published source — each is listed once.

    | Bypass class | Condition | Conditional check |
    | --- | --- | --- |
    | Nonce reuse | `script-src` carries a `nonce-` value | Fetch the same page twice; compare the nonce value. The same value twice is a reused (cached/static) nonce. Never reuse a live nonce to load an external script. |
    | Dangling-markup leak | nonce present | Static only: check whether attacker-controlled markup can be injected before the nonce-bearing `<script>` (unclosed tag/attribute). No exfiltration markup is sent; a leak is recorded as an observation, never proven by stealing a nonce. |
    | Base-uri hijack | no `base-uri` directive | Record the missing `base-uri` directive plus the relative `<script src>` paths from the analyzed JS. Observation until clean replay proves a canary load in the operator's own session against the target's own origin. |
    | Allow-listed CDN JSONP / Angular gadget | allow-listed CDN host in `script-src` (cdnjs, `*.googleapis.com`, unpkg, jsdelivr) | Static only: look for a JSONP endpoint or an AngularJS gadget (`angular.min.js` + `ng-app`) on the allow-listed host. No external script is loaded by the prober. |
    | `script-src 'self'` + same-origin JS reflection | `script-src 'self'` | Static only: look for a same-origin upload that serves `.js`, or an endpoint that reflects JS (open-redirect-to-JSON, JSONP). |
    | Nonce leak via CSS attribute selectors | nonce present, and attacker-controlled `<style>` reaches the page | Static only: check whether `script[nonce]` elements exist in the DOM and whether attacker-controlled CSS can be injected. Observation only — never build a `background:url(...)` exfiltration rule; CSS exfiltration is out of scope. |
    | `strict-dynamic` gadget surface | `strict-dynamic` in `script-src` | Trusted scripts may create new scripts: record the allow-listed scripts as a gadget surface, static only. No gadget is executed. |
  - Write `analyzed/xss-mxss/fingerprint.json` with sanitizer name, exact
    version, version source (header / `DOMPurify.version` / bundle string /
    `package.json`), CSP directives, Trusted Types enforcement, policies, and
    sinks. If no sanitizer is found, record `sanitizer: none` with the evidence
    checked, and continue to `mx.3` for the gate decision.
  - artifact: `workspace/<target>/analyzed/xss-mxss/fingerprint.json`
  - log: `workspace/<target>/logs/04e-xss-mxss.log`

```bash
# Capture headers through a filter: only the CSP header is logged.
# Set-Cookie and every other header never land in the log (no cookies in logs).
# If no CSP header is present, nothing is logged from this curl — the
# prober's `csp_trusted_types` field in `fingerprint.json` is authoritative.
/usr/bin/curl -s -D - -o /dev/null "$BASE_URL" 2>/dev/null \
  | /usr/bin/grep -i '^content-security-policy' \
  >> "$BASE/logs/04e-xss-mxss.log" 2>&1
/usr/bin/grep -rniE 'dompurify|DOMPurify\.sanitize|sanitize-html|bleach|clean\(' \
  "$BASE/analyzed" --include='*.js' --include='*.md' --include='*.txt' \
  | /usr/bin/cut -c1-200 | /usr/bin/sort -u | /usr/bin/wc -l \
  >> "$BASE/logs/04e-xss-mxss.log" 2>&1
/usr/bin/grep -rniE 'trustedTypes\.createPolicy|createHTML|createScriptURL|createScript' \
  "$BASE/analyzed" --include='*.js' \
  | /usr/bin/cut -c1-200 | /usr/bin/sort -u | /usr/bin/wc -l \
  >> "$BASE/logs/04e-xss-mxss.log" 2>&1
/usr/bin/python3 skills/04e-xss-mxss/scripts/probe_mxss.py \
  --base-url "$BASE_URL" --page / --fingerprint-only \
  --canary "$CANARY" --scope-file "$BASE/analyzed/xss-mxss/scope.md" \
  --out "$BASE/analyzed/xss-mxss/fingerprint.json" \
  >> "$BASE/logs/04e-xss-mxss.log" 2>&1
```

Read only the summary fields of `fingerprint.json` (`sanitizer`, `version`,
`version_source`, `csp_trusted_types`, `policies`, `recontext_sinks`). If the
prober reports the sanitizer is not loaded on the chosen page, use the page
from the Phase 02 evidence that does load it and re-run once.

### mx.3 Version-gated checks

No canary runs against a version that is not vulnerable per the table. This
step decides, in writing, which canary groups (if any) may run.

- [ ] `mx.3` Apply the version gate; decide which canary groups may run
  - Compare the pinned version from `mx.2` against the version table above,
    after re-verifying the rows against the current Cure53 advisory list.
  - If the pinned version is vulnerable per a table row, record the matched
    row(s) and the canary groups to run (`nesting-47875`, `generic-mxss`,
    `recontext-3.3.2`, `is-attr-3.2.1` — see `payloads/mxss.txt`).
  - The `recontext-3.3.2` group runs only if `mx.2` found a
    re-contextualization sink (sanitized output reinserted into a wrapper);
    without such a sink there is nothing to re-contextualize.
  - The `is-attr-3.2.1` group runs only if `mx.2` confirmed the non-default
    config (`ALLOWED_ATTR` contains `'is'`); on a default config it is N/A.
  - The `generic-mxss` group runs only alongside a matched version-gated row,
    as a neighbouring control on the same vulnerable sanitizer — never as a
    standalone sweep against an unlisted sanitizer. It also carries the
    neighbouring controls folded in from published references (MathML
    `<mglyph>` table variant, nested `<template>`, SVG `<animate>` /
    `<set onbegin>`); they run only under this same rule.
  - If the version is unknown or newer than every table row, check the current
    advisory list: if a newer advisory covers it, record that advisory (date,
    fixed version) and run only its canaries; otherwise record
    `decision: mx.4 N/A, reason: version not listed as vulnerable — check
    current advisory, do not assume vulnerable`.
  - If no sanitizer was found, or the pinned version is patched, record
    `decision: mx.4 N/A` with the reason.
  - The sanitizer gate stops `mx.4` only. `mx.5` is gated separately on Trusted
    Types enforcement observed in `mx.2`: it runs when CSP enforces Trusted
    Types, because a pass-through policy is independent of the sanitizer
    version; otherwise `mx.5` is N/A with a reason.
  - Write the decision to `analyzed/xss-mxss/gate.json` before any canary runs.
  - artifact: `workspace/<target>/analyzed/xss-mxss/gate.json`
  - log: `workspace/<target>/logs/04e-xss-mxss.log`

### mx.4 Published bypass canaries in the target's own page context

Run only the groups `mx.3` authorized, verbatim in structure, in a Playwright
session on a page the target itself serves and that loads its sanitizer. The
prober sanitizes each canary with the page's own `DOMPurify.sanitize()`, assigns
the sanitized output to `innerHTML` in the operator's own browser session, and
records both the sanitized output and the post-render mutation
(`outerHTML` after parsing). For the re-contextualization group it assigns the
sanitized output inside the wrapper the application uses.

- [ ] `mx.4` Run the version-gated bypass canaries via Playwright
  - Run only the groups listed in `gate.json`; pass `--groups` explicitly.
  - Record per canary: group, sanitized output, post-render `outerHTML`,
    whether the canary fired (`document.title` or console marker), and the
    request count. Results go to `canary-results.json` at mode `0600`.
  - Stop at the first canary execution per surface; do not run the remaining
    groups on that surface after a hit.
  - A firing canary is a primitive, not a finding, until `mx.6` replays it
    through the application's own flow.
  - If `mx.3` marked this step N/A, leave it `[ ]` with `N/A: <reason>` and do
    not run the prober.
  - artifact: `workspace/<target>/analyzed/xss-mxss/canary-results.json`
  - log: `workspace/<target>/logs/04e-xss-mxss.log`

```bash
/usr/bin/python3 skills/04e-xss-mxss/scripts/probe_mxss.py \
  --base-url "$BASE_URL" --page / \
  --payload-file skills/04e-xss-mxss/payloads/mxss.txt \
  --groups nesting-47875,generic-mxss \
  --canary "$CANARY" --scope-file "$BASE/analyzed/xss-mxss/scope.md" \
  --rate 2 --max-requests 80 \
  --out "$BASE/analyzed/xss-mxss/canary-results.json" \
  >> "$BASE/logs/04e-xss-mxss.log" 2>&1
```

For the re-contextualization group, add `--wrapper xmp` (or the wrapper found
in `mx.2`) and only the groups `mx.3` authorized:

```bash
/usr/bin/python3 skills/04e-xss-mxss/scripts/probe_mxss.py \
  --base-url "$BASE_URL" --page / \
  --payload-file skills/04e-xss-mxss/payloads/mxss.txt \
  --groups recontext-3.3.2 --wrapper xmp \
  --canary "$CANARY" --scope-file "$BASE/analyzed/xss-mxss/scope.md" \
  --rate 2 --max-requests 80 \
  --out "$BASE/analyzed/xss-mxss/canary-results.json" \
  >> "$BASE/logs/04e-xss-mxss.log" 2>&1
```

Round-trip renormalization test (mXSS innerHTML round-trip): run with
`--round-trip` alongside the authorized groups. For each authorized canary
the prober sanitizes it with the page's own `DOMPurify.sanitize()`, inserts
the sanitized output via `innerHTML`, re-serializes the host
(`host.innerHTML`), re-inserts the re-serialized string into a fresh host,
and records whether the second parse mutates into an executing form (canary
marker in the operator's own session only). Results land in
`canary-results.json` under `round_trip_results` (`first_pass_sanitized`,
`reserialized`, `post_second_parse_outer_html`, `mutated_on_reserialize`,
`executed`). A second-parse execution is a primitive, not a finding, until
`mx.6` replays it. If the first pass already fired, the round-trip is
skipped for that surface (stop-at-first-hit rule) and the skip is recorded.

```bash
/usr/bin/python3 skills/04e-xss-mxss/scripts/probe_mxss.py \
  --base-url "$BASE_URL" --page / \
  --payload-file skills/04e-xss-mxss/payloads/mxss.txt \
  --groups nesting-47875,generic-mxss --round-trip \
  --canary "$CANARY" --scope-file "$BASE/analyzed/xss-mxss/scope.md" \
  --rate 2 --max-requests 80 \
  --out "$BASE/analyzed/xss-mxss/canary-results.json" \
  >> "$BASE/logs/04e-xss-mxss.log" 2>&1
```

Sanitizer-config-weakening check (conditional): run with
`--check-config-weakening` when `mx.2` found DOMPurify loaded. In the
operator's own Playwright session only, the prober records the baseline
sanitize output for a fixed canary `<img>`, then sets
`Object.prototype.ALLOWED_ATTR = ["onerror", "src"]` (the published
DOMPurify config gadget), re-sanitizes, records whether the canary handler
survives, and deletes the prototype property afterwards. No `__proto__`
payload is sent to the server; nothing outside the operator's own browser
context is touched. The result is recorded in `canary-results.json` under
`config_weakening`. A weakened result is an observation: it proves the
pinned sanitizer reads its config from the prototype, not that the target
is pollutable. It becomes a candidate only if Phase 02 static evidence
shows a target-side `__proto__` / merge sink, and a finding only after
`mx.6` clean replay.

Live-test note (2026-11-23, Chrome 159): the canary groups were run against
DOMPurify 3.0.5 (vulnerable per the table) and 3.2.4 in a browser harness and
none fired — not even on the vulnerable version. Two reasons, both about the
harness, not the table:
- The `nesting-47875` payload (advisory-quoted) is neutered in pass 1: the
  sanitizer drops the `<img>` entirely, so there is nothing left to mutate.
  The group is therefore unverified as a detector in this harness; a negative
  here is inconclusive, not proof the target is patched.
- The `recontext-3.3.2` payloads are the advisory PoC form (closing sequence
  hidden in an `img alt` attribute) — but Chrome's serializer escapes `<` in
  attribute values, so the sequence never regains structural meaning on the
  second parse in-browser. The group is decisive only when the target
  sanitizes server-side (e.g. jsdom) where the sequence survives literally.
A negative canary run is never, on its own, evidence that the sanitizer is
safe — it is evidence only that these payloads did not fire in this harness.

```bash
/usr/bin/python3 skills/04e-xss-mxss/scripts/probe_mxss.py \
  --base-url "$BASE_URL" --page / \
  --payload-file skills/04e-xss-mxss/payloads/mxss.txt \
  --groups nesting-47875,generic-mxss --check-config-weakening \
  --canary "$CANARY" --scope-file "$BASE/analyzed/xss-mxss/scope.md" \
  --rate 2 --max-requests 80 \
  --out "$BASE/analyzed/xss-mxss/canary-results.json" \
  >> "$BASE/logs/04e-xss-mxss.log" 2>&1
```

Read only the summary: counts per group, which canaries fired, request count.
If the prober exits with the blocked code (`429` / CAPTCHA / lockout), stop the
run, record the control as working, and go to `mx.6`.

### mx.5 Trusted Types pass-through check

A Trusted Types policy that returns user input unmodified defeats the entire
protection — but only when Trusted Types is actually enforced and the policy is
reachable at a sink. A pass-through policy on a page without enforcement, or a
policy no sink ever uses, is not a finding.

- [ ] `mx.5` Check Trusted Types enforcement and policy pass-through
  - Enforcement: CSP `require-trusted-types-for 'script'` (enforcing, not
    `report-only`) or a `trusted-types` directive naming the policy. If the
    CSP is `report-only`, violations are logged but execution proceeds:
    record `N/A: Trusted Types report-only, not enforced` and stop this step.
  - Static: for each policy from `mx.2`, record in `trusted-types.tsv`
    (`policy`, `callback`, `verdict`, `sink`): `pass-through` if the callback
    returns its input unchanged, `sanitizes` if it transforms or validates the
    input, `constant` if it ignores the input. Note the sink that uses the
    policy, from the analyzed JS; the `default` policy applies to all sinks.
  - Live: run the prober in Trusted Types mode against the same page. It
    probes enforcement (plain-string assignment to `innerHTML` must throw when
    enforced) and calls `defaultPolicy.createHTML` / `createScriptURL` /
    `createScript` with the probe inputs from `payloads/trusted-types.txt`,
    comparing output to input. It never assigns a policy result to a sink.
    Named policies are tested live only if the page exposes them (for example
    on `window`); otherwise the static verdict stands and the limitation is
    recorded.
  - A finding needs all three: enforcement is on, a policy callback is
    pass-through, and that policy reaches a sink (default policy, or a named
    policy referenced at a sink in the analyzed JS). Anything less is recorded
    as an observation, never a finding.
  - If `mx.2` found no Trusted Types enforcement and no policies, leave this
    step `[ ]` with `N/A: <reason>`.
  - artifact: `workspace/<target>/analyzed/xss-mxss/trusted-types.tsv`
  - log: `workspace/<target>/logs/04e-xss-mxss.log`

```bash
/usr/bin/python3 skills/04e-xss-mxss/scripts/probe_mxss.py \
  --base-url "$BASE_URL" --page / --trusted-types \
  --payload-file skills/04e-xss-mxss/payloads/trusted-types.txt \
  --canary "$CANARY" --scope-file "$BASE/analyzed/xss-mxss/scope.md" \
  --rate 2 --max-requests 80 \
  --out "$BASE/analyzed/xss-mxss/trusted-types.tsv" \
  >> "$BASE/logs/04e-xss-mxss.log" 2>&1
```

### mx.6 Clean replay, kill-list, verify + report

- [ ] `mx.6` Clean replay, apply the kill-list, verify artifacts, write the summary, close the phase
  - Clean replay: take the single confirmed canary (at most one per surface)
    and submit it once through the application's own input-to-render flow —
    the operator's own test account and content only, in the operator's own
    Playwright session — and confirm the canary fires via the application's
    render, not the prober's manual `innerHTML` assignment. Record the input
    route, the render route, and the execution boolean in `replay.json`.
    If no canary fired in `mx.4`, or no delivery path exists, there is nothing
    to replay: record the reason in `replay.json` and do not replay.
  - Gate 0 validation — answer all three before writing any confirmed
    finding into the summary (adapted from hunt-xss Gate 0; proof here is
    the canary marker in the operator's own session, never cookie/token
    theft):
    1. What can the attacker DO right now? A concrete action: execute script
       in a victim's browser session on the target domain via the
       application's own render flow. "Canary fired" alone is not the
       answer — state what that execution represents (for example, script
       execution in the origin that renders the victim's authenticated
       view).
    2. What does the victim LOSE? Something real: session control (account
       takeover), sensitive data, money, or trust. If the victim is an
       unauthenticated user on a public page with no session, quantify what
       that user's browser is exposed to.
    3. Can it be reproduced in 10 minutes from scratch? A self-contained
       step sequence (input route → render route, canary token) any reviewer
       can follow in a current browser without special configuration. If it
       needs an outdated browser or a victim-side extension, do not report
       it as confirmed.
  - Kill-list — demote to N/A with a reason, never report as a finding:
    - self-only execution: the canary fires only in the operator's own
      prober session and there is no in-scope input whose output the
      application renders to any user (no stored field, no reflected
      parameter, no shared render)
    - CSP-blocked injection: the canary does not fire because the enforcing
      CSP blocks the inline handler — the control works
    - HTML-only with no script-capable sink: the output mutates but the render
      context cannot execute script (for example `textContent`, or an element
      with no script-capable sink)
    - patched sanitizer version: the pinned version is fixed per the current
      advisory
    - framework auto-escaping: the payload never reaches `innerHTML` because
      the framework escapes it first
    - reflected XSS on unauthenticated static / logout / 404 pages: no
      authenticated context and no plausible victim flow
  - A candidate that fails clean replay is demoted to N/A, never reported.
  - Verify every produced artifact exists and is non-zero; check result files
    are mode `0600`.
  - Write `reports/xss-mxss-summary.md` from local artifacts only.
  - Mark `mx.1`–`mx.6` `[x]` only when their artifacts exist and are
    verifiable. Leave N/A steps `[ ]` with `N/A: <reason>`.
  - Redact cookies and tokens; report the bypass path, not any secret.
  - Stop. Do not start another phase.
  - artifact: `workspace/<target>/reports/xss-mxss-summary.md`
  - log: `workspace/<target>/logs/04e-xss-mxss.log`

Final checks:

```bash
/usr/bin/find "$BASE/analyzed/xss-mxss" -type f -size 0 -print
/usr/bin/wc -l "$BASE/analyzed/xss-mxss/canary-results.json" "$BASE/analyzed/xss-mxss/trusted-types.tsv" 2>/dev/null
/usr/bin/grep -c '^' "$BASE/logs/04e-xss-mxss.log"
/usr/bin/stat -c '%a %n' "$BASE/analyzed/xss-mxss/canary-results.json" 2>/dev/null
```

## Checklist append block

Run once in `mx.1`. It appends the same items used above, so the reviewer can
verify paths.

```bash
BASE="workspace/app.example.com"
[ -f "$BASE/checklist.md" ] || : > "$BASE/checklist.md"

if ! /usr/bin/grep -q '`mx.1`' "$BASE/checklist.md"; then
  /usr/bin/printf '%s\n' \
    '' '## XSS mXSS — sanitizer mutation XSS and Trusted Types' \
    '- [ ] `mx.1` Initialize workspace, confirm authorization, load prior evidence' \
    '  - artifact: `workspace/<target>/analyzed/xss-mxss/scope.md`' \
    '  - log: `workspace/<target>/logs/04e-xss-mxss.log`' \
    '- [ ] `mx.2` Fingerprint the live sanitizer, pin its exact version, record CSP and Trusted Types state' \
    '  - artifact: `workspace/<target>/analyzed/xss-mxss/fingerprint.json`' \
    '  - log: `workspace/<target>/logs/04e-xss-mxss.log`' \
    '- [ ] `mx.3` Apply the version gate; decide which canary groups may run' \
    '  - artifact: `workspace/<target>/analyzed/xss-mxss/gate.json`' \
    '  - log: `workspace/<target>/logs/04e-xss-mxss.log`' \
    '- [ ] `mx.4` Run the version-gated bypass canaries via Playwright' \
    '  - artifact: `workspace/<target>/analyzed/xss-mxss/canary-results.json`' \
    '  - log: `workspace/<target>/logs/04e-xss-mxss.log`' \
    '- [ ] `mx.5` Check Trusted Types enforcement and policy pass-through' \
    '  - artifact: `workspace/<target>/analyzed/xss-mxss/trusted-types.tsv`' \
    '  - log: `workspace/<target>/logs/04e-xss-mxss.log`' \
    '- [ ] `mx.6` Clean replay, apply the kill-list, verify artifacts, write the summary, close the phase' \
    '  - artifact: `workspace/<target>/reports/xss-mxss-summary.md`' \
    '  - log: `workspace/<target>/logs/04e-xss-mxss.log`' \
    >> "$BASE/checklist.md"
fi
```

## Reporting

`reports/xss-mxss-summary.md` must be reproducible from local artifacts:

```markdown
# XSS mXSS Summary — <target>

- Program: <program name>, scope entry `<host>`
- Authorization: <policy clause or report reference>
- Result: confirmed | not confirmed | partially verified
- Sanitizer: <name> <pinned version> (source: <header / DOMPurify.version / bundle / package.json>)
- Version-gate decision: <matched advisory rows, or stop reason>
- Trusted Types: <enforced / report-only / absent>; policies: <names and verdicts>
- Gate 0: attacker can <concrete action>; victim loses <session control / data / money / trust>; reproducible in 10 minutes from scratch: yes/no + steps
- Evidence: `analyzed/xss-mxss/<file>` (counts only)

## Confirmed

| # | Check | Canary group | Delivery path | Observed | Impact | Confidence |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | <e.g. DOMPurify nesting mXSS> | `nesting-47875` | <input route → render route> | canary fired on clean replay | <who renders it> | high |

## Candidates (not confirmed)

- ...

## Demoted to N/A (kill-list)

- <reason>: <e.g. self-only execution, no delivery path>

## Data handling

- Customer data accessed: none | one record, metadata only
- Redactions applied: cookies, tokens, identifiers, values

## Limitations

- Out-of-scope hosts skipped: ...
- Rate limits, CAPTCHAs, or lockouts encountered: ...
- Sanitizer absent or patched: ...
```

Do not include passwords, cookies, bearer tokens, customer data, or secret
values. Do not include payload bodies or sanitized-output blobs — reference the
artifact path and counts. State severity only where the evidence supports it;
"canary fired on clean replay through the application's own flow" is stronger
than "sanitized output looked unsafe". Submit through the program's channel and
keep the local evidence directory private.

## Failure handling

- Authorization or scope unclear, or the policy forbids active XSS testing:
  stop before `mx.2`, leave items unchecked.
- Unreachable target: stop, record the reason in the log, leave items `[ ]`.
- Missing Phase 02 inputs (`analyzed/`, `outdated_libraries.md`,
  `js_audit_summary.md`): stop, record which inputs are missing, leave items
  `[ ]`. Fingerprinting from live headers alone is not a substitute for the
  static evidence when the version cannot be pinned.
- Sanitizer version cannot be pinned (conflicting sources, no version anywhere):
  record the conflict, do not guess a version. `mx.3` still runs and writes the
  decision to `gate.json`; mark `mx.4` N/A and go on to `mx.5` (only if Trusted
  Types enforcement was observed in `mx.2`) and `mx.6`.
- Sanitizer absent or patched: `mx.3` still runs and records the decision in
  `gate.json`; mark `mx.4` N/A with the reason. The skill does NOT stop here —
  still run `mx.5` if Trusted Types enforcement was observed in `mx.2`, then
  write the summary in `mx.6`.
- Rate limiting, lockout, or CAPTCHA: stop the run immediately, record the
  control as working, and do not attempt to defeat it.
- Playwright/Chromium missing: the prober prints an install hint and exits
  127 (skipped, not a failure). Record `skipped: playwright not installed`
  in the log, install Playwright + Chromium, and re-run; do not mark the
  step failed and do not fabricate artifacts.
- Candidate failing clean replay: demote to N/A, never report.
- Any non-zero script exit: keep the item unchecked, log the reason, and do not
  fabricate artifacts.

## Limitations

- This skill tests the sanitizer as configured and never pollutes shared
  state. The `mx.4` config-weakening check only asks, inside the operator's
  own browser session, whether the pinned DOMPurify reads `ALLOWED_ATTR`
  from `Object.prototype`; it sends no `__proto__` payload to the server.
  A target-side pollution sink (CVE-2024-45801's pollution prerequisite) is
  a separate matter that needs its own static evidence and clean replay.
- The version table is a dated snapshot; DOMPurify advisories appear
  frequently, so a version listed here as safe may have a newer advisory —
  re-verify before citing.
- `DOMPurify.version` is only readable on a page that loads DOMPurify; a page
  that does not load it proves nothing about the pages that do.
- Named Trusted Types policies cannot be enumerated from the browser API; the
  live probe covers enforcement and the `defaultPolicy`, while named policies
  are judged statically from the analyzed JS.
- The prober's canary test proves the sanitizer primitive in the operator's
  own session. Without a delivery path through the application's own flow
  (`mx.6`), there is no finding.
- CSP `report-only` for Trusted Types logs violations but does not block
  execution; a violation there is informative, not a finding.
- Findings are only as good as the observed execution. Sanitized output that
  "looks unsafe" but never fires the canary on clean replay is not a finding.
