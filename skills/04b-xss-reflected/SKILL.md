---
name: xss-reflected
description: Tests reflected cross-site scripting on an authorized bug bounty or penetration-test target, using context-classified canary probes of Phase 02 parameters and headers, OAuth redirect reflection checks, and Playwright execution detection in the operator's own session only.
mode: active
---

# Reflected XSS

## Objective

Find and prove a reflected cross-site scripting weakness on one authorized bug
bounty or penetration-test target. A finding is proven by script execution in
the operator's own Playwright session: a canary payload that changes
`document.title` or writes a console marker when the operator's own browser
loads a crafted URL. HTML reflection alone is never a finding.

Do not chase flags, planted artifacts, or challenge goals. This skill targets
real programs: the impact is script execution in a victim's browser session,
and the evidence is an executed canary plus a clean replay, not a reflected
string.

Verdicts are CONFIRMED (the canary executed in the operator's own browser)
or POSSIBLE (the canary is reflected into the DOM but did not execute).
POSSIBLE is never a finding on its own.

This is an active, single-target skill. Run it only against a host that the
program lists in scope and for which you have authorization for active XSS
testing. Do not chain into another phase.

Stored XSS, DOM XSS, mutation XSS (mXSS), postMessage XSS, markdown/rich-text
XSS, SVG upload XSS, and prototype-pollution gadgets are out of scope here;
use the dedicated skill for each if your build includes one. This skill covers
reflected XSS only, including OAuth `redirect_uri` / `returnTo` reflection.

## Rules of engagement

Read `AGENTS.md` and the program policy first. These rules narrow them.

### Policy gate — AGENTS.md §1

`AGENTS.md` §1 says discovery is read-only and forbids exploiting, fuzzing,
brute-forcing, or bypassing authentication. This skill is active by design: it
sends crafted payloads to the target. That conflict is resolved only by the
policy gate in `rf.1`, exactly as the Phase 03 skills do. Do not send any
active request until `rf.1` is complete:

- Authorization is a precondition. Record the program name, the in-scope
  entry, and the policy clause that permits active XSS testing in `rf.1`. If
  any is missing, stop and ask.
- The host must match the recorded scope entry exactly. Refuse localhost,
  RFC-1918, link-local, and metadata hosts (`169.254.169.254` and equivalents)
  unless the scope entry explicitly lists them.
- Stay inside the listed scope and the policy's exclusions. Out-of-scope
  hosts, uncovered wildcards, and third-party services are off limits.
- Respect the program's rate limits and automation rules. Default rate is
  2 requests/second; `--rate 0` is rejected by the prober. Never disable
  rate limiting.
- Bounded requests: default 80 requests per run, hard cap 300. Any run over
  120 requests requires `--confirm-authorized`.
- Stop at the first lockout, `429`, or CAPTCHA signal. Do not attempt to
  defeat, solve, purchase, or outsource a CAPTCHA or rate limit; record the
  control as working and stop.
- Stop probing a surface at its first confirmed execution. Continued payloads
  to a confirmed surface add risk without adding evidence.
- Canary-only payloads. Every payload carries a unique canary token that
  changes `document.title` or writes a console marker in the operator's own
  Playwright session. No cookie, `localStorage`, or token exfiltration. No
  `fetch` to an external collector. No keylogging. No payload that writes to
  another user's data. No payload aimed at any other user: execution is
  detected only in the operator's own browser session.
- Never use real, personal, or shared credentials. Use only the disposable
  Phase 03 test session, if one exists.
- Treat cookies, tokens, and secrets as sensitive: write results to `0600`
  files under `analyzed/xss-reflected/`, never print them in chat or reports,
  and never replay them against another host.
- Log redacted counts and booleans. Do not paste response bodies, cookies, or
  tokens into the log, chat, or report.
- Report through the program's channel, never publicly, and follow its
  disclosure timeline.

## Inputs

- `<target>`: authorized lowercase hostname, for example `app.example.com`.
- Base URL in scope, for example `https://app.example.com`.
- `workspace/<target>/` prepared by Phase 02, including:
  `analyzed/extracted/routes.txt`, parameter lists, and `analyzed/` JS
  findings. Without Phase 02 outputs there is nothing classified to probe;
  stop at `rf.1` and record the gap.
- Optional, from Phase 03: `auth/<label>.env` and
  `auth/<label>_storage.json` for the operator's own authenticated session.
  Authenticated probing runs only in that session, never in another user's.
- Playwright + Chromium; Python 3 standard library + `requests`.
- Payload data files under `skills/04b-xss-reflected/payloads/` (one file per
  reflection context). Never use one global payload list: a payload that fits
  an HTML-body context is the wrong test for an attribute or JS-string
  context, and a global list wastes the request budget and hides the sink.

Tooling check (redirect to the phase log):

```bash
BASE="workspace/app.example.com"
/usr/bin/mkdir -p "$BASE/logs" "$BASE/analyzed/xss-reflected" "$BASE/reports"
{
  /usr/bin/python3 -c 'import playwright; print("playwright ok")'
  /usr/bin/python3 -c 'import requests; print("requests", requests.__version__)'
  /usr/bin/ls -l skills/04b-xss-reflected/payloads/
} >> "$BASE/logs/04b-xss-reflected.log" 2>&1
```

If a tool is missing, record the failure, use the documented fallback, and
never install silently. If Playwright is missing, the prober prints an
install hint and exits 127 — a skip, not a failed run; record the reason and
stop.

## Read first

1. `AGENTS.md`
2. `workspace/<target>/checklist.md` (existing items only; do not overwrite)
3. `workspace/<target>/analyzed/extracted/routes.txt` and
   `workspace/<target>/reports/js_audit_summary.md` if present
4. `workspace/<target>/auth/<label>_storage.json` if `03-login-process`
   already ran (session for the operator's own account only)

## Output contract

| Path | Contents |
| --- | --- |
| `workspace/<target>/analyzed/xss-reflected/scope.md` | Program, scope entry, policy clause, canary run id |
| `workspace/<target>/analyzed/xss-reflected/targets.tsv` | Classified probe list: route, parameter/header, context |
| `workspace/<target>/analyzed/xss-reflected/targets-oauth.tsv` | Classified OAuth probe list: route, parameter, context |
| `workspace/<target>/analyzed/xss-reflected/probe-results.json` | Per-candidate reflected/executed verdicts, mode `0600` |
| `workspace/<target>/analyzed/xss-reflected/probe-results-oauth.json` | OAuth probe verdicts, mode `0600` |
| `workspace/<target>/analyzed/xss-reflected/candidates.tsv` | Candidates that executed, pending clean replay |
| `workspace/<target>/analyzed/xss-reflected/shot-<canary>.png` | Screenshot of the first CONFIRMED execution (only when `--shot` is passed; optional) |
| `workspace/<target>/analyzed/xss-reflected/replay-results.json` | Clean-replay verdicts, mode `0600` |
| `workspace/<target>/analyzed/xss-reflected/kill-list.md` | Demoted candidates with a reason each |
| `workspace/<target>/reports/xss-reflected-summary.md` | Findings, evidence paths, limitations |
| `workspace/<target>/logs/04b-xss-reflected.log` | Redacted operational log |
| `workspace/<target>/checklist.md` | Appended `rf.1`–`rf.6` items |

Checklist items are prefixed `rf.` so they never collide with other phases.

## Scripts

| Script | Purpose |
| --- | --- |
| `scripts/probe_xss.py` | Playwright prober: loads each classified candidate URL in the operator's own session, one fresh browser context per payload with a 400 ms async-sink wait, detects canary execution through four channels (`document.title` / console marker / hooked `window.__cbbx` sink / dialog), writes a per-result verdict (`confirmed` / `possible` / `rejected` / `skipped` with a reason), enforces rate, request-cap, host, and stop-on-`429`/CAPTCHA gates, writes `0600` JSON, optional `--shot` screenshot on the first CONFIRMED hit; exits 0 on a completed run, 2 on a usage/policy-gate failure, 127 when Playwright is missing (skip with install hint) |

Payloads ship as data files, not code, so `SKILL.md` stays short:

| File | Context | Use when the value lands in… |
| --- | --- | --- |
| `payloads/html-body.txt` | HTML body | Element content between tags |
| `payloads/attribute.txt` | Attribute | A quoted (or unquoted) attribute value |
| `payloads/url.txt` | URL | An `href` / `src` / redirect target |
| `payloads/js-string.txt` | JS string | A quoted JavaScript string literal |
| `payloads/oauth-redirect.txt` | OAuth redirect | `redirect_uri` / `returnTo` / `state` reflected on an OAuth page |
| `payloads/waf-bypass.txt` | WAF/filter fallback | An HTML-body landing zone where the base payloads are filtered (second pass via `--payload-file waf-bypass.txt`, `rf.2`) |

Every payload contains the literal placeholder `__CANARY__`. The prober (or
the operator, for manual probes) replaces it with the run's unique canary
token. There is exactly one canary format in this skill: `cbbx` plus 10
lowercase hex characters (14 characters total), for example `cbbx9f3ac2d1e4`.
The prober rejects any other format. Marker discipline: the canary is a
unique random alphanumeric string, 8+ characters, with no English words —
never `test`, `marker`, `evil`, `attacker`, `payload`, `javascript`, or
`script` — so a firing canary cannot be confused with page text or a decoy
example payload. Never send a payload with the literal placeholder, and
never reuse a canary token across runs: a reused token cannot distinguish a
fresh execution from a stale one.

## Context map

Classify every candidate before probing. The context decides the file, and
the file decides the payload. Do not probe an unclassified parameter.

| Reflection observed (Phase 02 or one manual read) | Context | Payload file | Step |
| --- | --- | --- | --- |
| Value appears between tags in the response body | HTML body | `html-body.txt` | `rf.2` |
| Value appears inside a quoted attribute (`value="…"`, `title="…"`) | Attribute | `attribute.txt` | `rf.2` |
| Value appears in an `href` / `src` / `action` URL | URL | `url.txt` | `rf.2` |
| Value appears inside a `<script>` string literal | JS string | `js-string.txt` | `rf.2` |
| Value appears in a header (`User-Agent`, `Referer`) reflected on an error/debug page | HTML body or attribute, per the sink | matching file | `rf.2` |
| UTM parameter (`utm_source`, `utm_medium`, `utm_campaign`) reflected on a marketing page | Context of where the value lands (usually HTML body) | matching file | `rf.2` |
| Value appears in the URL fragment (`#key=…`) and page JS reads it into a sink | Sink context (HTML body, attribute, URL, JS string) | matching file, `parameter=fragment:<name>` | `rf.2` |
| Value serialized into an inline `<script>` JSON block (SSR bootstrap `__NEXT_DATA__` / `__INITIAL_STATE__`, JSON-LD) | JS string | `js-string.txt` (breakout payloads) | `rf.2` |
| `redirect_uri`, `returnTo`, `state`, or `RelayState` reflected on an OAuth page | OAuth redirect | `oauth-redirect.txt` | `rf.3` |
| Value echoed inside a JSON response; endpoint accepts `?callback=` | JS string (callback) | `js-string.txt` | `rf.2` |
| Value is reflected but only inside a comment, `<title>` text with no sink, or a JSON string the page never renders as HTML | No script-capable sink | — (kill-list, `rf.6`) | `rf.6` |
| Framework auto-escapes the value (`&lt;`, `&quot;`, React text node) | Escaped | — (kill-list, `rf.6`) | `rf.6` |

How to classify: fetch the route once with a benign marker value (a unique
random alphanumeric string, 8+ characters, no English words — for example
`x4hd2k9pq`), find where the marker lands in the response, and read the
characters immediately around it. Probe sanitizer behavior with the harmless
string `aaa"bbb'ccc<ddd` first: it shows which characters are escaped and
which context the value lands in before any payload is sent. Record the
context in `targets.tsv`; a row without a context is not probed. A single
`replace()` — or any filter that only handles one context — is not a
defense: test each context separately (HTML body, quoted attribute,
JavaScript string, URL, DOM sink); a filter that escapes `<` in the body
may still leave an attribute or JS-string sink open.

Baseline check (before claiming reflection): fetch the route once with no
marker and search the baseline response for the run canary — if the canary
appears naturally in the page, discard it, generate a new one, and re-probe.
This single check catches most false-positive reflection reports.

## Phase steps

### rf.1 Initialize, confirm scope, load prior evidence

- [ ] `rf.1` Initialize workspace, confirm authorization, load prior evidence
  - Normalize `<target>`; reject `/`, `..`, whitespace, and shell metacharacters.
  - Require the workspace to be exactly `workspace/<target>`.
  - Record the program name, scope entry, and authorization/policy reference
    in `analyzed/xss-reflected/scope.md` before sending an active request.
    If any is missing, stop and ask. This is the policy gate that resolves
    the `AGENTS.md` §1 read-only rule for this active skill.
  - Confirm the policy permits active XSS testing, and note any exclusion
    (for example no authenticated probing, no OAuth flows).
  - Refuse localhost, RFC-1918, link-local, and metadata hosts unless the
    scope entry explicitly lists them.
  - Generate one unique canary run id in the skill's single format, `cbbx`
    plus 10 lowercase hex characters (for example `cbbx9f3ac2d1e4`), and
    record it in `scope.md`. Never reuse a canary across runs. Marker
    discipline: the canary is random alphanumeric, 8+ characters, with no
    English words; the prober rejects any other format.
  - Create `analyzed/xss-reflected/`, `reports/`, and `logs/` if absent.
  - Append the `rf.1`–`rf.6` items only if `rf.1` is not already present.
  - Read prior routes, parameter lists, and JS findings; list candidate
    reflection surfaces without requesting them yet.
  - artifact: `workspace/<target>/analyzed/xss-reflected/scope.md`
  - log: `workspace/<target>/logs/04b-xss-reflected.log`

```bash
TARGET="app.example.com"          # replace with the authorized target
BASE_URL="https://app.example.com" # replace with the in-scope base URL
BASE="workspace/$TARGET"
CANARY="cbbx$(/usr/bin/head -c 5 /dev/urandom | /usr/bin/od -An -tx1 | /usr/bin/tr -d ' \n')"
LOGLINE="$(/usr/bin/date -u +%FT%TZ) phase=04b skill=xss-reflected target=$TARGET"
/usr/bin/mkdir -p "$BASE/logs" "$BASE/analyzed/xss-reflected" "$BASE/reports"
/usr/bin/printf '%s step=rf.1 scope=recorded canary=%s base=%s\n' "$LOGLINE" "$CANARY" "$BASE_URL" \
  >> "$BASE/logs/04b-xss-reflected.log"
```

Candidate surfaces to collect from prior evidence, without probing yet:

- search, error, and confirmation pages that echo a query parameter
- redirect parameters: `redirect`, `url`, `next`, `return`, `returnTo`,
  `continue`, `dest`, `go`, `forward`, `rurl`, `target`
- OAuth authorize / callback / logout routes and their `redirect_uri`,
  `returnTo`, `state`, `RelayState` parameters
- headers reflected on error or debug pages (`User-Agent`, `Referer`)
- UTM parameters (`utm_source`, `utm_medium`, `utm_campaign`) reflected on
  marketing pages
- signin / OAuth callback pages where tokens land in the URL fragment (see `rf.3`)
- JS sinks near reflected values: `innerHTML`, `document.write`, `eval`,
  `dangerouslySetInnerHTML`, `v-html` (note the sink; the sink alone is not
  a finding)
- the `Content-Security-Policy` header on each candidate route (a blocking
  CSP is a kill-list reason, not a finding)

### rf.2 Context-classified canary probing

Never send a payload to an unclassified parameter, and never use one global
payload list. Each row of `targets.tsv` names exactly one context, and the
prober loads only that context's file for that row.

- [ ] `rf.2` Probe classified parameters and headers with context payloads
  - Build `analyzed/xss-reflected/targets.tsv` with columns
    `route`, `parameter`, `context`, `method` (`GET` only in this skill).
    One row per route + parameter + context. Header probes use
    `parameter=header:User-Agent` (or `header:Referer`) and the context of
    the sink the header lands in. Fragment probes use
    `parameter=fragment:<name>`: the prober injects into the URL fragment,
    preserving query-vs-fragment placement (the fragment never reaches the
    server). UTM rows use the context of where the value lands.
  - Classify each row from one benign-marker fetch (see Context map). Rows
    with no script-capable sink go to the kill-list in `rf.6`, not here.
  - Baseline check, before the first probe of a route: fetch the route once
    with no canary and search the baseline response for the run canary. If
    the canary appears, discard it, generate a new one, and re-probe.
  - Run the prober with the run canary. Default budget is 80 requests;
    hard cap 300; over 120 requires `--confirm-authorized`. Default rate
    is 2 requests/second; `--rate 0` is rejected.
  - The prober loads each candidate URL in the operator's own Playwright
    session (with the Phase 03 storage state when one exists), one fresh
    browser context per payload with a 400 ms async-sink wait, and records
    `reflected` (canary literal present in the page), `executed` (canary
    fired through `document.title`, console, the hooked `window.__cbbx`
    sink, or a dialog), and a per-result verdict (`confirmed` / `possible`
    / `rejected` / `skipped` with a reason).
  - Stop the run on the first `429`, lockout, or CAPTCHA signal, and stop
    probing a surface at its first confirmed execution.
  - Write every candidate that executed to `candidates.tsv` for replay.
  - artifact: `workspace/<target>/analyzed/xss-reflected/targets.tsv`
  - log: `workspace/<target>/logs/04b-xss-reflected.log`

```bash
/usr/bin/python3 skills/04b-xss-reflected/scripts/probe_xss.py \
  --base "$BASE_URL" \
  --targets "$BASE/analyzed/xss-reflected/targets.tsv" \
  --payload-dir skills/04b-xss-reflected/payloads \
  --canary "$CANARY" \
  --storage-state "$BASE/auth/label_storage.json" \
  --out "$BASE/analyzed/xss-reflected/probe-results.json" \
  --candidates "$BASE/analyzed/xss-reflected/candidates.tsv" \
  --rate 2 --max-requests 80 \
  >> "$BASE/logs/04b-xss-reflected.log" 2>&1
```

Omit `--storage-state` when no Phase 03 session exists; those candidates are
then probed unauthenticated only. Optional: add
`--shot "$BASE/analyzed/xss-reflected/shot-$CANARY.png"` to the prober
command to save a screenshot of the first CONFIRMED execution. Read only the summary counts:

```bash
/usr/bin/python3 -c 'import json; d=json.load(open("workspace/app.example.com/analyzed/xss-reflected/probe-results.json")); print({k: len(v) for k, v in d.items()} if isinstance(d, dict) else len(d))'
/usr/bin/wc -l "$BASE/analyzed/xss-reflected/candidates.tsv"
```

What to look for:

- **POSSIBLE — reflected, not executed**: the canary literal is in the page
  (or DOM) but no execution channel fired. The value reaches the page but
  no script-capable sink runs it. Never a finding on its own; note the sink
  (or its absence) for the report's not-confirmed section.
- **CONFIRMED — executed**: the canary fired through at least one execution
  channel — `document.title` equals the canary, the console carries the
  canary marker, the hooked `window.__cbbx` sink fired, or a dialog carried
  the canary. Stop probing that surface and record the candidate.
- **CSP-blocked**: the payload is reflected and would execute, but the
  browser console reports a CSP violation and nothing runs. Kill-list in
  `rf.6`, with the CSP directive recorded.
- **Encoded on reflection**: the payload returns as `&lt;svg`, `%3Csvg`, or
  similar. The sink is escaped; try no further encoding variants beyond the
  context file, and kill-list it if nothing executes.
- **Incomplete filter**: a single `replace()`, a first-occurrence-only
  escape, or a filter that handles one context (for example `<` escaped in
  the HTML body but not inside an attribute or JS string) is not a
  defense. If one context is filtered, probe the same parameter in each
  other context it lands in before kill-listing the surface.

If a route needs a POST body or a multi-step form to reflect a value, do not
force it through this prober: record the route in the report as untested with
the reason, and probe it manually only within the same budget and gates.

Conditional surfaces (only when Phase 02 found them; same budget and gates):

- **JSONP / JSON content-type confusion**: for an endpoint that echoes a
  parameter inside a JSON response and accepts `?callback=`, probe it as a
  normal parameter row with context `js-string` and parameter `callback`
  (see the context map). Separately, request the same endpoint once with
  `Accept: text/html` (manual curl) and record the returned `Content-Type`:
  if the endpoint serves the echoed JSON as `text/html`, record it as a
  candidate for manual verification in `rf.5` — the prober does not send
  `Accept` overrides.
- **JSON-in-script injection**: if Phase 02 found attacker-influenced data
  serialized into an inline `<script>` block (SSR bootstrap such as
  `__NEXT_DATA__` / `__INITIAL_STATE__`, hydration data, or JSON-LD),
  probe it as a normal parameter row with context `js-string` using the
  `</script>` breakout payloads in `js-string.txt`. First check the
  escaping with a benign marker containing `</script>`: if the response
  contains the literal `</script>` the block is breakable; if it contains
  `\u003c/script` the value is neutralized for inline-script use and the
  surface is kill-listed. `JSON.stringify` alone does not make content safe
  inside a `<script>` element.
- **WAF/filter fallback second pass**: if every payload in a context file is
  filtered (no reflection at all) on an HTML-body surface, re-run the
  prober over those rows only with `--payload-file waf-bypass.txt` (same
  budget, rate, and gates). The file's payloads assume an HTML-body landing
  zone; do not force them onto js-string or URL rows. A filtered base file
  is not a kill-list reason until the fallback pass also fails to execute.
- **WebSocket echo (manual, no prober support)**: if Phase 02 found a
  WebSocket endpoint that echoes client messages, connect once in the
  operator's own session, send one canary message, and observe whether the
  render in the operator's own session executes it. Record the endpoint,
  the message, and the verdict as a manual row in `probe-results.json`
  (route, parameter `ws:message`, context `html-body`). Do not broadcast
  to other clients and do not send to a shared channel.
- **PDF-viewer reflection (manual)**: if the app embeds pdf.js with a
  `?file=` parameter, test the viewer URL with a canary fragment/parameter
  and record whether the viewer reflects it into the page. Execution proof
  only in the operator's own session; a reflected value with no sink is
  kill-list, not a finding.

### rf.3 Conditional OAuth redirect_uri / returnTo reflection test

Run only when Phase 02 or `rf.1` found an OAuth authorize, callback, logout,
or signin route. Otherwise leave `[ ]` with `N/A: no OAuth reflection surface`.

- [ ] `rf.3` Test OAuth redirect_uri / returnTo reflection when in scope
  - Use only `payloads/oauth-redirect.txt`. These payloads place the canary
    inside the redirect value the OAuth page may reflect, for example
    `redirect_uri=https://<target>/callback?error=<svg onload=…>` and
    `returnTo=javascript:document.title='…'`.
  - Test the authorize, callback error, and logout routes the program lists
    in scope. Never point a `redirect_uri` at a third-party host, and never
    use a real user's authorization code: use the operator's own session
    and the program's own client id, or skip the flow.
  - Test signin and OAuth callback pages where tokens land in the URL
    fragment (`#access_token=…`, `#id_token=…`): the fragment never reaches
    the server, so server-side scanners miss it entirely. Add fragment rows
    with `parameter=fragment:<name>` (context `oauth-redirect`) to
    `targets-oauth.tsv` and probe them the same way. Use only the
    operator's own session; never use a real user's token.
  - A reflected `redirect_uri` that merely redirects is an open redirect,
    not XSS, and is not reported here. Only canary execution counts.
  - The Auth0 `returnTo` pattern (CVE-2025-67716) is the reference case:
    a `returnTo` value that injects unintended parameters into the
    authorization request and is reflected unescaped on the resulting page.
  - artifact: `workspace/<target>/analyzed/xss-reflected/probe-results-oauth.json`
  - log: `workspace/<target>/logs/04b-xss-reflected.log`

```bash
/usr/bin/python3 skills/04b-xss-reflected/scripts/probe_xss.py \
  --base "$BASE_URL" \
  --targets "$BASE/analyzed/xss-reflected/targets-oauth.tsv" \
  --payload-dir skills/04b-xss-reflected/payloads \
  --canary "$CANARY" \
  --payload-file oauth-redirect.txt \
  --out "$BASE/analyzed/xss-reflected/probe-results-oauth.json" \
  --candidates "$BASE/analyzed/xss-reflected/candidates.tsv" \
  --rate 2 --max-requests 20 \
  >> "$BASE/logs/04b-xss-reflected.log" 2>&1
```

Append OAuth candidates to the same `candidates.tsv` used by `rf.2` — that
file is the replay input in `rf.5`, so no separate merge is needed;
`probe-results-oauth.json` is evidence only.

### rf.4 Playwright execution detection in the operator's own session

This step is the detection itself, performed by the prober in `rf.2`/`rf.3`
and reviewed here. It is listed separately so the reviewer can verify that
no finding rests on string matching alone.

- [ ] `rf.4` Confirm execution in the operator's own Playwright session
  - For every row in `candidates.tsv`, verify from
    `probe-results.json` that the verdict is `confirmed` because the canary
    fired through an execution channel — `document.title` equals the
    canary, the console carries the canary marker, the hooked
    `window.__cbbx` sink fired, or a dialog carried the canary — not
    because the payload string merely appears in the HTML.
  - Confirm the execution happened in the operator's own session: the run
    used the operator's Playwright browser and, where applicable, the
    operator's own Phase 03 storage state. No other user's session, no
    admin review, no shared-content trigger was involved.
  - Confirm the canary token in the evidence matches the run id in
    `scope.md` and the skill's single format (`cbbx` + 10 hex). A
    mismatched or reused canary invalidates the candidate.
  - Record the CSP header observed on each executed surface. If CSP blocked
    the payload, the candidate was never executed: move it to the kill-list.
  - artifact: `workspace/<target>/analyzed/xss-reflected/candidates.tsv`
  - artifact (optional, `--shot` only): `workspace/<target>/analyzed/xss-reflected/shot-<canary>.png`
  - log: `workspace/<target>/logs/04b-xss-reflected.log`

Verdicts (formal; the prober writes one per result row, with a reason):

| Verdict | Meaning |
| --- | --- |
| `confirmed` / CONFIRMED | The canary executed in the operator's own browser. Report-ready only after a clean replay (`rf.5`). |
| `possible` / POSSIBLE | The canary is reflected into the DOM but did not execute (likely CSP/escaping). Worth a manual look, never a finding on its own. |
| `rejected` | No reflection and no execution. Not a finding. |
| `skipped` | The probe could not run (navigation error, stop signal, or Playwright missing). Not a finding; record the reason. |

Detection rules, in order (four channels: title / console / hooked sink /
dialog):

1. `document.title` equals the canary after load → executed.
2. Console message equals or contains the canary marker → executed.
3. The hooked `window.__cbbx` sink fired with the canary → executed. The
   prober installs the hook in every fresh browser context before load;
   payloads call it only when present (`window.__cbbx&&window.__cbbx(…)`),
   so a manual probe without the hook is unaffected.
4. A browser dialog (alert/confirm/prompt) carried the canary → executed.
   No payload in this skill opens a dialog deliberately; the prober
   listens only to record and auto-dismiss dialogs the page itself raises.
5. Canary literal present in page HTML/DOM but no channel fired →
   reflected only (POSSIBLE), not executed.
6. Browser console reports a CSP violation and no channel fired →
   CSP-blocked, kill-list.

Never treat an `alert(1)` dialog, a Collaborator-style callback, or a
reflected payload string as execution evidence. This skill uses no
`alert()`, no external collector, and no exfiltration of any kind. The
dialog channel above records a dialog only when the page itself raises one
carrying the canary; no payload opens one.

### rf.5 Clean replay of every candidate

Every candidate is replayed once, from a fresh browser context, with a fresh
canary, before it may be reported. A candidate that fails clean replay is
demoted, never reported.

- [ ] `rf.5` Clean-replay every candidate with a fresh canary
  - Generate a second canary (for example `cbbx<10 hex>`, different
    from `rf.1`) and record it in `scope.md` as the replay canary.
  - Replay each row of `candidates.tsv` exactly once, in a fresh Playwright
    context with no prior state except the operator's own Phase 03 storage
    state when the original execution needed it. Same route, same
    parameter, same context, same payload shape, new canary.
  - A candidate replays only if the fresh canary executes under the same
    detection rules as `rf.4`. Anything else — reflected only, CSP-blocked,
    error page, changed response — is demoted to the kill-list with the
    reason.
  - Stop replaying a surface at its first confirmed replay; do not send
    further payloads to it.
  - Cache-poisoning chain check (only for a CONFIRMED candidate whose
    response is cacheable). Record the `Cache-Control` header of the
    confirmed response: if it is `private`, `no-store`, or `no-cache`,
    note that and stop. If it is cacheable (`public` with a `max-age`),
    test each unkeyed input — `X-Forwarded-Host`, `X-Original-URL`, and
    any unkeyed cookie — with a benign random marker (never the executing
    payload): send one request carrying the marker in the unkeyed input,
    then fetch the same URL from a clean session and check whether the
    marker appears. If it does, the cache is poisonable and the reflected
    XSS escalates to stored-equivalent for every visitor until the TTL
    expires; record the chain in the report. Never poison a shared cache
    with an executing payload, and skip this check if the program policy
    forbids cache-poisoning tests.
  - artifact: `workspace/<target>/analyzed/xss-reflected/replay-results.json`
  - log: `workspace/<target>/logs/04b-xss-reflected.log`

```bash
CANARY2="cbbx$(/usr/bin/head -c 5 /dev/urandom | /usr/bin/od -An -tx1 | /usr/bin/tr -d ' \n')"
/usr/bin/python3 skills/04b-xss-reflected/scripts/probe_xss.py \
  --base "$BASE_URL" \
  --targets "$BASE/analyzed/xss-reflected/candidates.tsv" \
  --payload-dir skills/04b-xss-reflected/payloads \
  --canary "$CANARY2" --replay \
  --storage-state "$BASE/auth/label_storage.json" \
  --out "$BASE/analyzed/xss-reflected/replay-results.json" \
  --rate 2 --max-requests 20 \
  >> "$BASE/logs/04b-xss-reflected.log" 2>&1
```

The `--replay` flag makes the prober read `candidates.tsv` (route, parameter,
context, payload) instead of `targets.tsv`, and write verdicts to the replay
results file. Omit `--storage-state` when the original execution was
unauthenticated.

Cache-poisoning probe (benign marker only, never the executing payload):

```bash
MARKER="x4hd2k9pq"
# One request carrying the marker in the unkeyed input; body discarded.
/usr/bin/curl -sk -o /dev/null -w '%{http_code}\n' "$BASE_URL/page?param=value" -H "X-Forwarded-Host: $MARKER.invalid" \
  >> "$BASE/logs/04b-xss-reflected.log" 2>&1
# Clean fetch: only the count is logged, never the body.
/usr/bin/curl -sk "$BASE_URL/page" | /usr/bin/grep -c "$MARKER" \
  >> "$BASE/logs/04b-xss-reflected.log" 2>&1
```

A count of 1 or more means the cache stored the marker and served it to a
clean session: the cache is poisonable. Repeat for `X-Original-URL` and any
unkeyed cookie.

### rf.6 Kill-list, verify, report

- [ ] `rf.6` Apply the kill-list, verify artifacts, write the summary, stop
  - Demote every non-replaying candidate to `kill-list.md` with a reason.
    Apply the kill-list to every candidate, including ones that executed
    once but failed replay.
  - Gate 0 — answer all three questions for every CONFIRMED finding before
    it is reported:
    1. What can the attacker DO right now? State the concrete action the
       executed canary represents: JavaScript executing in a victim's
       browser session on the target domain (for example reading page
       content or performing actions as the victim). "An alert box
       appears" is not an answer.
    2. What does the victim LOSE? Session control, sensitive data, money,
       or trust — quantified for the actual page. If the page has no
       authenticated session and no sensitive action, say so plainly.
    3. Can it be reproduced in 10 minutes from scratch? The replayed PoC
       URL (or step sequence) must fire in a current browser with no
       special setup. If it needs an outdated browser or a specific
       extension, it is not report-ready.
    A finding that cannot answer all three is demoted to the kill-list
    with the reason, not reported.
  - POSSIBLE rows (reflected, did not execute) are not findings and are not
    kill-list entries: they stay in `probe-results.json` and are listed in
    the report's not-confirmed section for a manual look.
  - Confirm every produced artifact exists and is non-zero.
  - Write `reports/xss-reflected-summary.md` from local artifacts only.
  - Mark `rf.1`–`rf.6` `[x]` only when their artifacts exist and are
    verifiable. If a step does not apply (for example `rf.3` on a target
    with no OAuth surface), leave it `[ ]` and add `N/A: <reason>`.
  - Redact cookies and tokens; report the execution path, not any secret.
  - Stop. Do not start another phase.
  - artifact: `workspace/<target>/reports/xss-reflected-summary.md`
  - log: `workspace/<target>/logs/04b-xss-reflected.log`

Final checks:

```bash
/usr/bin/find "$BASE/analyzed/xss-reflected" -type f -size 0 -print
/usr/bin/wc -l "$BASE/analyzed/xss-reflected/targets.tsv" "$BASE/analyzed/xss-reflected/candidates.tsv"
/usr/bin/grep -c '^' "$BASE/logs/04b-xss-reflected.log"
```

#### Kill-list

Every entry below is `N/A` with a reason, never a finding:

| Kill reason | Meaning |
| --- | --- |
| Self-only execution | The payload executed only in a context the operator fully controls (for example a value echoed only into the operator's own settings preview) with no victim session that would render it |
| CSP-blocked injection | The payload is reflected but the Content-Security-Policy blocks execution; record the blocking directive |
| HTML-only, no script-capable sink | The value is reflected as inert text, inside a comment, or in a JSON string the page never renders as HTML |
| Patched sanitizer version | The sink runs through a sanitizer at or above its patched version and the payload does not execute (for example DOMPurify at a current version) |
| Framework auto-escaping | The framework escapes the value (`&lt;`, `&quot;`, React text node) before render |
| Reflected XSS on unauthenticated static / logout / 404 pages | Execution on a page with no authenticated session context and no sensitive action reachable from it; record the page and the reason |

Write one line per demoted candidate in `kill-list.md`: route, parameter,
context, reason. A candidate with no kill-list entry and no replay verdict is
unfinished, not a finding.

## Checklist append block

Run once in `rf.1`. It appends the same items used above, so the reviewer can
verify paths.

```bash
BASE="workspace/app.example.com"
[ -f "$BASE/checklist.md" ] || : > "$BASE/checklist.md"

if ! /usr/bin/grep -q '`rf.1`' "$BASE/checklist.md"; then
  /usr/bin/printf '%s\n' \
    '' '## Reflected XSS' \
    '- [ ] `rf.1` Initialize workspace, confirm authorization, load prior evidence' \
    '  - artifact: `workspace/<target>/analyzed/xss-reflected/scope.md`' \
    '  - log: `workspace/<target>/logs/04b-xss-reflected.log`' \
    '- [ ] `rf.2` Probe classified parameters and headers with context payloads' \
    '  - artifact: `workspace/<target>/analyzed/xss-reflected/targets.tsv`' \
    '  - log: `workspace/<target>/logs/04b-xss-reflected.log`' \
    '- [ ] `rf.3` Test OAuth redirect_uri / returnTo reflection when in scope' \
    '  - artifact: `workspace/<target>/analyzed/xss-reflected/probe-results-oauth.json`' \
    '  - log: `workspace/<target>/logs/04b-xss-reflected.log`' \
    '- [ ] `rf.4` Confirm execution in the operator'"'"'s own Playwright session' \
    '  - artifact: `workspace/<target>/analyzed/xss-reflected/candidates.tsv`' \
    '  - artifact (optional, --shot only): `workspace/<target>/analyzed/xss-reflected/shot-<canary>.png`' \
    '  - log: `workspace/<target>/logs/04b-xss-reflected.log`' \
    '- [ ] `rf.5` Clean-replay every candidate with a fresh canary' \
    '  - artifact: `workspace/<target>/analyzed/xss-reflected/replay-results.json`' \
    '  - log: `workspace/<target>/logs/04b-xss-reflected.log`' \
    '- [ ] `rf.6` Apply the kill-list, verify artifacts, write the summary, stop' \
    '  - artifact: `workspace/<target>/reports/xss-reflected-summary.md`' \
    '  - log: `workspace/<target>/logs/04b-xss-reflected.log`' \
    >> "$BASE/checklist.md"
fi
```

## Reporting

`reports/xss-reflected-summary.md` must be reproducible from local artifacts:

```markdown
# Reflected XSS Summary — <target>

- Program: <program name>, scope entry `<host>`
- Authorization: <policy clause or report reference>
- Result: confirmed | not confirmed | partially verified
- Canary run id: <cbbx…> (replay canary: <cbbx…>)
- Requests sent: <count> (cap 300, rate 2/s)

## Confirmed

| # | Route | Parameter | Context | Payload shape | Evidence |
| --- | --- | --- | --- | --- | --- |
| 1 | `/search` | `q` | HTML body | `<svg onload=…>` (canary) | `analyzed/xss-reflected/replay-results.json` |

Gate 0 for each confirmed finding — attacker can: …; victim loses: …;
reproducible in 10 minutes from scratch: yes/no. Cache-poisoning chain (if
tested): ….

## Candidates (not confirmed)

- ... (POSSIBLE rows — reflected, did not execute — are listed here, never as findings.)

## Kill-list

| Route | Parameter | Context | Reason |
| --- | --- | --- | --- |
| `/logout` | `returnTo` | OAuth redirect | Reflected XSS on unauthenticated logout page |

## Data handling

- Sessions used: operator's own Phase 03 test session only | none
- Redactions applied: cookies, tokens, identifiers, values

## Limitations

- Out-of-scope hosts skipped: ...
- Rate limits, CAPTCHAs, or lockouts encountered: ...
- Routes not probed (POST-only, multi-step): ...
```

Do not include cookies, bearer tokens, session values, or secret values. State
severity only where the evidence supports it; "executed in the operator's own
session and replayed with a fresh canary" is stronger than "reflected".
Submit through the program's channel and keep the local evidence directory
private.

## Failure handling

- Authorization or scope unclear: stop before `rf.2`, leave items unchecked.
- Policy forbids active XSS testing: stop at `rf.1`, record the policy
  clause, and probe nothing.
- Missing Phase 02 outputs: stop at `rf.1`, record the missing files, leave
  items `[ ]`. There is nothing classified to probe.
- Missing Phase 03 session: probe unauthenticated surfaces only; record
  authenticated surfaces as untested with the reason.
- Unreachable target: stop, record the reason, leave items `[ ]`.
- Rate limiting, lockout, or CAPTCHA: stop the run immediately, record the
  control as present, and do not attempt to defeat it.
- No sinks or no candidates: `N/A` with the reason, still write the summary.
- Candidate failing clean replay: demote to the kill-list, never report it.
- Self-XSS that needs the victim to paste a payload is not a finding. If a
  self-only setting can be changed cross-origin (missing or weak CSRF
  token), record it as an observation for the auth skill, not as an XSS
  finding here.
- Any non-zero script exit: keep the item unchecked, log the reason, and do
  not fabricate artifacts.
- Playwright missing: the prober prints an install hint and exits 127.
  That is a skip, not a failed run: record the reason, leave items `[ ]`,
  and install Playwright only with the user's approval.
- Canary in the wrong format: the prober rejects it and exits 2. Regenerate
  in the `cbbx` + 10 hex format.
- Baseline collision: the run canary appears in a no-marker baseline
  response. Discard it, generate a new one, and re-probe.

## Limitations

- Reflected XSS only. Stored, DOM, mXSS, postMessage, and upload vectors
  need their own skills; a sink noted here is a handoff, not a finding.
- GET parameters and reflected headers only. POST-only and multi-step forms
  are recorded as untested, not probed through this skill.
- Execution is proven only in the operator's own Playwright/Chromium
  session. Another browser may parse the same payload differently; note the
  browser in the report.
- A blocking CSP, a patched sanitizer, or framework auto-escaping ends the
  candidate at the kill-list; bypassing those controls is out of scope.
- Findings are only as good as the observed execution. A reflected payload
  string with no `document.title` change and no console marker is not XSS.
- Fragment injection points are tested only where the route's fragment keys
  are listed in `targets.tsv`; the fragment never reaches the server, so a
  server-side scan cannot see these.
- The WAF-bypass second pass covers HTML-body-shaped payloads only.
- No payload opens an `alert()`/`confirm()`/`prompt()` dialog; the dialog
  channel only records dialogs the page itself raises.
