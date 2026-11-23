---
name: xss-dom
description: Finds and proves DOM-based XSS on an authorized target by mapping dangerous sinks in Phase 02 JavaScript, tracing tainted sources to those sinks, and confirming execution with a canary payload in the operator's own Playwright session.
mode: active
---

# DOM XSS

## Objective

Find and prove a DOM-based XSS flaw on one authorized target: client-side
JavaScript takes attacker-controllable data (a URL fragment, query string,
storage value, or similar source) and passes it, unsanitized, to a sink that
parses it as HTML or executes it as script (`innerHTML`, `document.write`,
`eval`, and their framework equivalents). A finding is proven only by a
canary execution in the operator's own Playwright session: the page's
`document.title` becomes a unique token, or the console shows the matching
`HUMUS-XSS-<token>` marker. Nothing else counts as proof. Tokens use one
format only: `cbbx` + 10 hex chars (for example `cbbx9f3a2b1c4d`), a
unique random alphanumeric string with no English words; the console
marker is `HUMUS-XSS-<token>`.

This skill is deliberately narrow. It covers static sink mapping,
source-to-sink tracing, and execution proof for DOM XSS only.

- `postMessage` handlers belong to skill `04f` — do not test them here
  beyond noting a handler's existence for that skill.
- Trusted Types policy bypasses belong to skill `04e` — do not test them
  here beyond noting a policy's existence for that skill.
- Stored XSS belongs to `04c`; reflected (server-side) XSS is out of scope
  here except where the kill-list in `dm.5` demotes it.

Do not chase flags or planted artifacts. Do not chain into another phase.

## Rules of engagement

Read `AGENTS.md` first. `AGENTS.md` §1 says discovery is read-only and to
never exploit, fuzz, brute-force, or bypass authentication. This skill is
active by design, so it may run **only** under the policy gate below, in
exactly the way the Phase 03 skills do in prose: the gate narrows §1, it
does not waive it. If the gate is not met, stop before `dm.2` and ask.

- Authorization is a precondition. Record the program name, the in-scope
  entry, and the policy clause that permits XSS testing in `dm.1`, in
  `workspace/<target>/analyzed/xss-dom/scope.md`, before any active request.
  If any is missing, stop and ask.
- Stay inside the listed scope and the policy's exclusions. Out-of-scope
  hosts, uncovered wildcards, and third-party services are off limits.
- Host must match scope. Refuse `localhost`, RFC-1918 addresses, and
  cloud-metadata hosts (`169.254.169.254`, `metadata.google.internal`, and
  equivalents) unless they are explicitly listed in scope.
- Bounded requests: default 80 per run, hard cap 300. More than 120
  requests requires `--confirm-authorized` on the prober in `dm.4`.
- Rate: default 2 req/s. `--rate 0` is rejected. Never exceed the program's
  stated rate limit.
- Stop at the first lockout, `429`, or CAPTCHA signal. Record the control
  as working; do not attempt to defeat it, solve it, or route around it.
- Stop at the first confirmed execution per surface. Continued requests
  after a hit add risk without adding evidence.
- Canary-only payloads. A payload may only change `document.title` to a
  unique token or write a console marker, in the operator's own Playwright
  session. Marker discipline: the token is a unique random alphanumeric
  string, 8+ chars, no English words and no protocol keywords
  (`cbbx` + 10 hex chars); never reuse a token across surfaces, and run
  the baseline check in `dm.4` (load the clean page first and confirm the
  token appears nowhere) before claiming an execution. No cookie,
  `localStorage`, sessionStorage, or token
  exfiltration; no `fetch()` to an external collector; no keylogging; no
  payload that writes to another user's data. Payloads ship as data in
  `payloads/canary.txt`, never as exfiltration code.
- Use only your own session and your own test data. Never use real customer
  accounts, and never trigger execution in another user's session.
- No denial of service, no destructive writes, no changes to another
  user's state.
- Treat cookies, tokens, and secrets as sensitive: write them to `0600`
  files under `analyzed/xss-dom/` if they must be recorded at all, never
  print them in chat, logs, or reports, and redact them everywhere.
  The prober records titles, console markers, statuses, and lengths only —
  never response bodies.
- Report through the program's channel, never publicly, and follow its
  disclosure timeline.

## Inputs

- `<target>`: authorized lowercase hostname, for example `app.example.com`.
- Base URL in scope, for example `https://app.example.com`.
- `workspace/<target>/` with Phase 02 outputs: `analyzed/` JavaScript
  (unminified bundles), `analyzed/extracted/routes.txt`, and parameter
  lists if present; `reports/js_audit_summary.md` if present.
- Optional, from Phase 03: a session from `03-login-process` when an
  authenticated flow is needed to reach a traced sink.
- Playwright + Chromium; Python 3 standard library only (no extra
  packages for this skill).

Tooling check (redirect to the phase log):

```bash
BASE="workspace/app.example.com"
/usr/bin/mkdir -p "$BASE/logs" "$BASE/analyzed/xss-dom" "$BASE/reports"
{
  /usr/bin/python3 --version
  /usr/bin/python3 -c 'import playwright; print("playwright ok")'
  /usr/bin/ls "$BASE/analyzed" | /usr/bin/head -n 20
} >> "$BASE/logs/04d-xss-dom.log" 2>&1
```

If Playwright is missing, `dm.2`–`dm.3` (static work) can still run; `dm.4`
is blocked — record that, leave it `[ ]`, and do not substitute another
browser or a curl-based "proof". If Phase 02 outputs are missing, stop:
this skill does not re-collect JavaScript; run Phase 01/02 first.

## Read first

1. `AGENTS.md`
2. `workspace/<target>/checklist.md` (existing items only; do not overwrite)
3. `workspace/<target>/reports/js_audit_summary.md` if present
4. `workspace/<target>/analyzed/extracted/routes.txt` and parameter lists
   if present
5. `workspace/<target>/auth/accounts.tsv` if `03-login-process` already ran

## Output contract

| Path | Contents | Step |
| --- | --- | --- |
| `workspace/<target>/analyzed/xss-dom/scope.md` | Program, scope entry, policy clause, host check | dm.1 |
| `workspace/<target>/analyzed/xss-dom/sinks.tsv` | Sink/source/guard matches, `file:line` | dm.2 |
| `workspace/<target>/analyzed/xss-dom/summary.json` | Counts per pattern, per file (mode `0600`) | dm.2 |
| `workspace/<target>/analyzed/xss-dom/traces.tsv` | Source → sink traces with evidence | dm.3 |
| `workspace/<target>/analyzed/xss-dom/proof.tsv` | Canary attempts: surface, token, observed title/marker/hook/dialog hits, verdict (`CONFIRMED` / `POSSIBLE` / `REJECTED` / `SKIPPED`) and reason (mode `0600`) | dm.4 |
| `workspace/<target>/analyzed/xss-dom/proof.png` | Screenshot of the first `CONFIRMED` hit, only when `--shot` is passed in `dm.4` (mode `0600`, operator's own session only) | dm.4 |
| `workspace/<target>/analyzed/xss-dom/replay.tsv` | Clean-replay results per candidate | dm.5 |
| `workspace/<target>/reports/xss-dom-summary.md` | Findings, evidence paths, kill-list, limitations | dm.5 |
| `workspace/<target>/logs/04d-xss-dom.log` | Redacted operational log | all |
| `workspace/<target>/checklist.md` | Appended `dm.1`–`dm.5` items | dm.1 |

Checklist items are prefixed `dm.` so they never collide with other phases.

## Scripts

| Script | Purpose |
| --- | --- |
| `scripts/sink_scan.py` | Local-only static sink/source scanner over Phase 02 JS; no requests, no JS execution, `0600` outputs. Run it with `--help` before use. |

There is no shipped Playwright prober: the proof step is a short inline
snippet in `dm.4` so the operator sees every request it makes. Payloads are
data, not code: see `payloads/canary.txt`.

## Sink and source tables

Distilled from the reference knowledge base (DOM-XSS sections only); no
payout tiers, no Burp/DOM Invader dependency, no exfiltration payloads.

### Sinks — where tainted data becomes code

| Sink | Pattern | Notes |
| --- | --- | --- |
| `innerHTML` | `.innerHTML =` | Most common DOM XSS sink; assignment parses HTML |
| `outerHTML` | `.outerHTML =` | Replaces the element itself; same risk |
| `document.write` / `writeln` | `document.write(` | Writes into the live document stream |
| `insertAdjacentHTML` | `.insertAdjacentHTML(` | HTML insertion at a position |
| `eval` | `eval(` | Executes a string as code |
| `Function` | `new Function(` | Same as `eval` with a fresh scope |
| String `setTimeout` / `setInterval` | `setTimeout("...")` | String argument is `eval`'d |
| `dangerouslySetInnerHTML` | React prop | Every use is a candidate; check what flows into `__html` |
| `v-html` | Vue directive | Same role as `innerHTML` in Vue |
| jQuery `.html(` | `.html(` | HTML setter; `.text(` is the safe counterpart |
| jQuery `.append(` | `.append(` | HTML insertion; same risk as `.html(` when given a string |
| Angular interpolation | `{{...}}` binding | Template injection: `constructor.constructor` canary when a binding reaches a template |
| `location` assignment | `location =` / `location.href =` | `javascript:` URL from a source is execution |
| `.src =` | `.src =` | Only a sink when the value can be `javascript:`/`data:text/html` |
| Rails `html_safe` / `raw()` | `.html_safe`, `raw(` | Marks a string HTML-safe; user input flowing through it is a candidate |
| Rails `translate` / `t()` | `translate(`, `I18n.t(` | Translation helper marks strings HTML-safe and interpolates input through locale keys |
| AngularJS app / template | `ng-app`, `ng-controller`, `angular.js` | Legacy AngularJS (<1.6) only; detection probe `{{7*7}}` → `49`; see CSTI sub-check |
| AngularJS `ng-bind-html` / `$sce` | `ng-bind-html`, `$sce.trustAsHtml`, `$compile(` | Template compiled from attacker-influenced data |
| Svelte `{@html}` | `{@html ...}` | Same role as `innerHTML` in Svelte 5 |
| Angular `bypassSecurityTrust*` | `bypassSecurityTrustHtml/Script/Url/...` | Explicit trust bypass; every use is a candidate |
| Astro `set:html` | `set:html` | Same role as `innerHTML` in Astro |
| Vue dynamic `:is` | `:is="..."` | Dynamic component resolution from attacker-influenced data |
| Lit `unsafeHTML` | `unsafeHTML(` | Same role as `innerHTML` in Lit |
| `setHTMLUnsafe` | `setHTMLUnsafe(` | Newer HTML-injection API; same risk as `innerHTML` |
| `createElement('script')` | `createElement('script')` | Script injection when `src`/`text` is attacker-influenced |
| `window.open` | `window.open(` | Navigation sink; check protocol validation on the URL |
| `srcdoc` | `.srcdoc =` | HTML document injected into an iframe |
| `setAttribute` URL attrs | `setAttribute('href'/'src'/'srcdoc'/...)` | URL-bearing attribute set from attacker-influenced data |
| Props spreading | `{...props}`, `{...rest}` | Attacker-controlled props forwarded to a gadget component (`<a>`, `<iframe>`, router link); check which security-sensitive props can be forwarded |
| JSON-in-script bootstrap | `__NEXT_DATA__`, `__INITIAL_STATE__`, `__NUXT__`, `__APOLLO_STATE__`, `application/ld+json` | Attacker-influenced data serialized into an inline `<script>`; `JSON.stringify` alone does not stop `</script>` breakout — see sub-check |
| DOM clobbering | `<form id=...>`, `<a id=... name=...>` | Named elements create globals that can overwrite a value the app reads (`window.config`, `.toString()`); see sub-check |
| Prototype-pollution keys | `__proto__`, `constructor[prototype]` | Pollution path; a finding needs a reachable gadget below, not the key alone |
| Lodash `_.template` | `_.template(` | `sourceURL` gadget: template source can carry script |
| GA `hitCallback` | `hitCallback:` | Gadget: a polluted `hitCallback` is invoked as a function |
| DOMPurify config | `ALLOWED_ATTR:` | Gadget/reachability only here — the `__proto__` weakening proof belongs to `04e` |
| Merge / assign | `Object.assign`, `_.merge`, `_.extend`, `deepmerge` | Merge of attacker-influenced data is the pollution path to a gadget |
| jQuery `parseHTML` / `globalEval` | `$.parseHTML(`, `jQuery.globalEval(` | HTML parsing / global eval gadgets |

The scanner covers `.js/.jsx/.ts/.tsx/.mjs/.vue` only: Rails `.erb`/`.rb`
helpers (`html_safe`, `raw`, `translate`) are flagged only where they
appear in scanned JS/templates — a Rails app needs its templates read by
hand in `dm.3`.

A sink with only a literal or a framework-escaped value is not a finding.
A sink fed by a sanitizer (`DOMPurify.sanitize`, `sanitizeHtml`) is a
candidate only if the sanitizer version/config is known-bypassable — that
assessment belongs to `04e`; here, record it and move on.

### Sources — where attacker-controllable data enters

| Source | Pattern | Notes |
| --- | --- | --- |
| `location.hash` | `location.hash` | Fragment; never sent to the server — classic DOM XSS source |
| `location.search` | `location.search` | Query string, client-side read |
| `location.href` / `pathname` | `location.href` | Full URL / path, often parsed by hand |
| `document.URL` | `document.URL` | Same as `location.href` in most browsers |
| `document.location` / `window.location` | `document.location` / `window.location` | Same as `location.href` |
| `document.referrer` | `document.referrer` | Attacker-controlled when linked from an attacker page |
| `document.baseURI` | `document.baseURI` | Base URL the page resolves relative URLs against |
| `URLSearchParams` | `new URLSearchParams(` | Check which parameter is read, and where it flows |
| `localStorage` / `sessionStorage` read | `.getItem(` | Stored value can be attacker-set on a shared origin |
| `window.name` | `window.name` | Persists across navigations; check before trusting |

### Guards — read these before claiming a sink

`DOMPurify.sanitize(`, `sanitizeHtml(`, `.textContent =`,
`encodeURIComponent(`. A guard on the traced path demotes the trace to
N/A unless the guard is demonstrably bypassed in this build — and a
bypass claim needs its own proof in `dm.4`, not an assumption.
`\u003c` escaping (`.replace(/</g, '\\u003c')`) and
`serialize-javascript` guard JSON-in-script blocks:
`JSON.stringify` alone is not a guard inside a `<script>` element.

Fragment keys are first-class injection points: a URL like
`page#name=x&redirect=y` has two fragment injection points (`name`,
`redirect`) in addition to its query parameters. In `dm.3` record the
source as `location.hash:<key>`; in `dm.4` the prober (`--source
fragment`) replaces only the traced fragment key and preserves the other
fragment keys and the query string.

### Framework sink map — Presence ≠ Exploitation

Reflection of HTML tags does NOT mean XSS is exploitable. Modern
frameworks escape text by default; a finding needs a sink, not just a
reflection.

| Framework | Default behavior | XSS possible only with |
| --- | --- | --- |
| React/JSX | Escapes all text | `dangerouslySetInnerHTML`, `innerHTML` on refs |
| Vue | Escapes `{{ }}` | `v-html` directive, dynamic `:is` |
| Angular | Escapes `{{ }}` | `[innerHTML]` binding, `bypassSecurityTrust*` |
| Svelte | Escapes `{ }` | `{@html}` tag |
| Next.js RSC | Escapes JSX text | `dangerouslySetInnerHTML` in components, Server Actions / RSC serialization |
| Plain HTML/JS | Does NOT escape | `innerHTML`, `document.write()`, `eval()` |

Verification checklist for every candidate: (1) payload is
reflected/stored (presence); (2) payload appears in a renderable context
(sink check); (3) payload executes in the browser (proof in `dm.4`). If
(1) passes but (2) fails, the verdict is HTML storage without an
exploitable sink — not a finding.

### Framework dangerous-API reference (2024–2026)

| Framework | Dangerous pattern | Note |
| --- | --- | --- |
| React 19 | `dangerouslySetInnerHTML`, `use()` hook with unsanitized data | Concurrent-rendering races |
| Vue 3.4+ | `v-html`, dynamic `:is="..."` | Composition API refs |
| Svelte 5 | `{@html ...}`, runes `$state`/`$derived` with HTML | |
| Next.js 15 | Server Actions, RSC serialization, `next/script strategy="beforeInteractive"` | RSC/Server Actions rows also appear in `04g`; that overlap is intended |
| Angular 17 | `bypassSecurityTrust*`, `[innerHTML]` | |
| Astro 4.x | `set:html`, framework islands with unescaped props | |
| Remix 2.x | Loader data XSS, `<Scripts/>` inline data, form action injection | |

### Prototype-pollution gadgets — reachability only

A pollution path (`__proto__` / `constructor[prototype]` in a query,
fragment, or JSON merge) is a lead, not a finding. In this skill check
only whether a gadget is reachable: a trusted library reads the polluted
property and executes or renders it.

| Gadget | Trigger | What to check in `dm.3` |
| --- | --- | --- |
| jQuery `.html` | `?__proto__[innerHTML]=<canary HTML>` | First-party code passes the polluted value to `.html(` / `.append(` |
| Lodash `_.template` | `Object.prototype.sourceURL` set | Template compiled from attacker-influenced data; `sourceURL` carries the canary |
| DOMPurify `ALLOWED_ATTR` | `Object.prototype.ALLOWED_ATTR = ["onerror","src"]` | Config weakening via `__proto__` — the pollution + weakening proof belongs to `04e`; here record only whether the gadget/config is reachable from a traced source |
| Google Analytics `hitCallback` | `?__proto__[hitCallback]=<canary>` | A polluted `hitCallback` is invoked as a function by analytics code on the page |

Do not attempt persistent pollution on shared or SSR-cached pages: a
polluted prototype can break the page for other users. A gadget with no
attacker-controlled pollution path is not a finding.

### Conditional sub-checks (dm.3 only — only when the trigger is present)

- **AngularJS CSTI (legacy AngularJS <1.6 only; modern Angular 2+, React,
  Vue are not affected).** Trigger: the page uses AngularJS (`ng-app` /
  `ng-controller`, `angular.js`, `{{ }}` interpolation). Detection probe:
  deliver `{{7*7}}` through the traced source — if it renders `49` (not
  the literal text), the value is evaluated as an Angular expression.
  Sandbox-escape canaries are in `payloads/canary.txt` (common
  `constructor.constructor` form and the no-quotes `orderBy` /
  `fromCharCode` variant, for when `$eval` is unavailable and string
  literals are disallowed). For the no-quotes variant the operator
  computes the character codes of the canary JS fresh for that token (see
  the payload file) — never reuse codes from another token.
- **JSON-in-script injection.** Trigger: attacker-influenced data is
  serialized into an inline `<script>` block (SSR bootstrap such as
  `__NEXT_DATA__` / `__INITIAL_STATE__` / `__NUXT__` / `__APOLLO_STATE__`,
  hydration data, or JSON-LD). Check for `<`-neutralization
  (`.replace(/</g, '\\u003c')`, `serialize-javascript`, or a
  framework-provided serializer documented to neutralize `<`).
  `JSON.stringify` alone is NOT sufficient: a string value containing
  `</script>` can terminate the element early. Confirm the attacker can
  supply a breakout string and the resulting context permits script
  execution before claiming anything; the breakout canary is in
  `payloads/canary.txt`.
- **DOM clobbering.** Trigger: the app reads a named `window` property
  that was never declared (for example `window.config`), or calls
  `.toString()` on such a value, or a filter traverses DOM properties
  (`.attributes`, `.nodeName`) that a clobbered element can shadow.
  Shapes: `<a id="<name>" href="javascript:...">` (the anchor's `href`
  is its `toString()` value), `<form id="<name>"><input name="<prop>"
  ...></form>` (nested properties: `config.url`), and the nested-form
  variant `<form id=x></form><form id=x><img ...></form>`. The name is
  always the traced global from `dm.3` — there is no generic clobber
  payload. Clobbering a `document` property (`document.cookie`,
  `document.body`) via a named `img`/`form`/`iframe` element is the same
  check one level up.
- **Signin / OAuth-callback pages.** Trigger: the page is `/signin`,
  `/oauth/callback`, `/auth/return`, or equivalent. These pages are
  high-value because OAuth implicit-flow callbacks land tokens in the
  URL fragment (`#access_token=...`), and a DOM XSS there executes in a
  privileged context. Test them like any other traced surface — and never
  read, record, or exfiltrate the real fragment token: the canary alone
  is the proof, and the real token is redacted everywhere like any other
  secret.

## Phase steps

### dm.1 Initialize, confirm scope, load prior evidence

- [ ] `dm.1` Initialize workspace, confirm authorization, load prior evidence
  - Normalize `<target>`; reject `/`, `..`, whitespace, and shell metacharacters.
  - Require the workspace to be exactly `workspace/<target>`.
  - Record the program name, scope entry, and authorization/policy clause in
    `analyzed/xss-dom/scope.md` before any active request. If any is missing,
    stop and ask.
  - Confirm the policy permits XSS testing and active requests at 2 req/s.
  - Verify the host matches scope; refuse `localhost`, RFC-1918, and
    metadata hosts unless explicitly listed in scope.
  - Create `analyzed/xss-dom/`, `reports/`, and `logs/` if absent.
  - Append the `dm.1`–`dm.5` items only if `dm.1` is not already present.
  - Read prior routes, JS findings, and existing accounts; list candidate
    pages (search, profile, preview, error, share) without requesting them yet.
    Always include signin / OAuth-callback / auth-return pages when they are
    in scope: tokens land in the fragment there, so a DOM XSS on those pages
    is high-value. Never record a real fragment token — the canary is the
    only proof.
  - artifact: `workspace/<target>/analyzed/xss-dom/scope.md`
  - log: `workspace/<target>/logs/04d-xss-dom.log`

```bash
TARGET="app.example.com"          # replace with the authorized target
BASE_URL="https://app.example.com" # replace with the in-scope base URL
BASE="workspace/$TARGET"
LOGLINE="$(/usr/bin/date -u +%FT%TZ) phase=04d skill=xss-dom target=$TARGET"
/usr/bin/mkdir -p "$BASE/logs" "$BASE/analyzed/xss-dom" "$BASE/reports"
/usr/bin/printf '%s step=dm.1 scope=recorded base=%s\n' "$LOGLINE" "$BASE_URL" \
  >> "$BASE/logs/04d-xss-dom.log"
```

`scope.md` must contain, at minimum: program name, scope entry, policy
clause, base URL, and the host-match verdict. No active request happens
before this file exists.

### dm.2 Static sink mapping over Phase 02 JavaScript

Local only — no requests, no browser, no JS execution.

- [ ] `dm.2` Map sinks and sources in Phase 02 analyzed JS
  - Run `sink_scan.py` over `analyzed/` (the Phase 02 unminified output).
  - Read only the summary counts, then the `sinks.tsv` rows for the
    highest-value sinks (`innerHTML`, `document.write`, `eval`,
    `dangerouslySetInnerHTML`, `v-html`).
  - Record the framework (React/Vue/vanilla), the sanitizer in use if any,
    and the CSP header only if Phase 02 already recorded it — do not fetch
    it here.
  - If no sinks are found, mark the remaining steps N/A with that reason,
    still write the summary in `dm.5`, and stop.
  - artifact: `workspace/<target>/analyzed/xss-dom/sinks.tsv`
  - log: `workspace/<target>/logs/04d-xss-dom.log`

```bash
/usr/bin/python3 skills/04d-xss-dom/scripts/sink_scan.py \
  --target "$TARGET" \
  --js-dir "$BASE/analyzed" \
  --out-dir "$BASE/analyzed/xss-dom" \
  >> "$BASE/logs/04d-xss-dom.log" 2>&1
```

Read only summaries:

```bash
/usr/bin/python3 -c "import json; d=json.load(open('$BASE/analyzed/xss-dom/summary.json')); print(d['files_scanned'], d['matches'], d['by_kind'])"
/usr/bin/awk -F'\t' '$3=="sink" {print $4}' "$BASE/analyzed/xss-dom/sinks.tsv" | /usr/bin/sort | /usr/bin/uniq -c | /usr/bin/sort -rn
```

What to look for:

- A sink in first-party code on a page that reads a URL/storage source.
  Third-party library sinks (analytics, ads) are candidates only if
  first-party code passes them tainted data.
- `dangerouslySetInnerHTML` / `v-html` fed by a variable, not a literal.
- `eval` / `new Function` fed by anything other than a constant.
- A sink with a guard on the same path — note the guard, do not claim it.
- `history.pushState` / `replaceState` is NOT a sink on its own: it does
  not load the URL it is given. Flag it only if a subsequent consumer
  renders or navigates on the pushed URL (kill-list in `dm.5`).
- Framework sinks from the sink map: a `dangerouslySetInnerHTML` /
  `v-html` / `{@html}` / `set:html` fed by a variable, not a literal —
  and a reflection with no such sink is HTML storage, not a finding.
- Rails `html_safe` / `raw(` / `translate(` where user input flows through
  them; AngularJS `ng-app` / `ng-bind-html` (legacy <1.6 only).
- Prototype-pollution gadget reachability: a merge/assign of
  attacker-influenced data plus a gadget read (jQuery `.html`, lodash
  `_.template`, `hitCallback`, DOMPurify `ALLOWED_ATTR`) — record the
  gadget; the pollution proof itself belongs to `04e`.
- Props spreading (`{...props}`) onto a gadget component (`<a>`,
  `<iframe>`, router link) where the attacker can control a forwarded
  security-sensitive prop.

### dm.3 Source-to-sink tracing

Still local: read the code around each `dm.2` hit and follow the data.

- [ ] `dm.3` Trace which tainted source reaches which sink
  - For each sink from `dm.2`, read the surrounding function (not the whole
    file) and answer: which source feeds it, through what transforms?
  - Record one row per trace in `traces.tsv`: `source  sink  file:line
    (source)  file:line (sink)  transforms  guard  verdict`.
  - Verdicts: `candidate` (tainted flow, no guard), `guarded` (sanitizer /
    encoding on the path), `unreachable` (source is a constant or
    server-set value), `needs-auth` (page requires the Phase 03 session).
  - Rank candidates: hash/query source + HTML sink first; storage source
    second; `eval`/`Function` sinks first regardless of source.
  - Keep at most the top 10 candidates for `dm.4`; the rest stay listed
    as untried with a reason.
  - artifact: `workspace/<target>/analyzed/xss-dom/traces.tsv`
  - log: `workspace/<target>/logs/04d-xss-dom.log`

```tsv
# traces.tsv — header
source	sink	source_loc	sink_loc	transforms	guard	verdict
location.hash	innerHTML	search.js:42	search.js:47	decodeURIComponent	none	candidate
location.search	dangerouslySetInnerHTML	Profile.tsx:18	Profile.tsx:31	URLSearchParams.get("bio")	none	candidate
localStorage-read	innerHTML	settings.js:88	settings.js:91	JSON.parse	textContent-on-other-branch	guarded
```

Tracing rules:

- A transform is only a guard if it actually neutralizes the sink:
  `encodeURIComponent` helps in a URL context, not inside `innerHTML`;
  `textContent` on a different branch does not guard this sink.
- `decodeURIComponent` / `decodeURI` / `unescape` on the path strengthen
  the trace — the app is deliberately decoding attacker input.
- If the flow crosses a function boundary, note the intermediate function
  name in `transforms`; do not guess the flow — if you cannot follow it,
  verdict is `unreachable` with reason `flow-not-followed`.
- Fragment parameters are first-class injection points: for a URL with
  a fragment like `#name=x&redirect=y`, record one trace per fragment
  key as source `location.hash:<key>` (in addition to the query
  parameters). The prober (`--source fragment`) replaces only the
  traced key and preserves the query string and the other fragment keys.
- Apply the conditional sub-checks (AngularJS CSTI, JSON-in-script,
  DOM clobbering, signin/OAuth-callback) only when their trigger is
  present; record `conditional:<name>` in `transforms` when a sub-check
  was applied and its outcome.
- For a prototype-pollution gadget trace, record the pollution path and
  the gadget read separately; verdict stays `candidate` only if both
  are traced, and the `__proto__` weakening proof is left to `04e`.
- A trace whose sink is `history.pushState` / `replaceState` alone is
  `unreachable` with reason `history-api-not-a-sink`.
- `postMessage` sources and Trusted Types policies found here are noted
  in one line each for skills `04f` / `04e` and are not traced further.

### dm.4 Playwright execution proof in the operator's own session

Active step. The gates in Rules of engagement apply in full. One canary
per traced source, one surface at a time, in the operator's own session
only (Phase 03 session if the page needs auth — never another user's).

- [ ] `dm.4` Prove execution with a canary payload per traced candidate
  - Generate one fresh unique token per surface: `cbbx` + 10 hex chars
    (for example `cbbx9f3a2b1c4d`); never reuse a token across surfaces.
    Marker discipline: the token is a unique random alphanumeric string,
    8+ chars, no English words and no protocol keywords — never `test`,
    `marker`, `evil`, `javascript`, or `script`.
  - Baseline check first: load the clean page (no payload) in a fresh
    browser context and confirm the token and the `HUMUS-XSS-<token>`
    marker appear nowhere (title, console, DOM). If the token appears on
    the clean page, discard it and generate a new one — never claim an
    execution on a token the page already contains. For a `hash` /
    `fragment` source the target URL is loaded in a fresh page afterwards:
    a fragment-only change is a same-document navigation and page scripts
    do not re-run, so a hash sink would never fire on a second goto in
    the baseline page.
  - Take the payload shape from `payloads/canary.txt` for the sink's
    context (HTML sink, script sink, or URL sink). Substitute only the
    token. Do not invent exfiltration payloads. For an AngularJS CSTI
    trace, use the detection probe `{{7*7}}` first, then the
    sandbox-escape canary; for the no-quotes variant compute the
    character codes fresh for that token.
  - Deliver it through the traced source only (e.g. set the fragment for
    a `location.hash` trace, the query string for a `location.search`
    trace, the traced fragment key for a `location.hash:<key>` trace).
    Do not type it into unrelated fields.
  - Observe only, on three channels: did `document.title` become the
    token, did the console show `HUMUS-XSS-<token>`, did the hooked
    `window.__cbbx` sink fire, or did a dialog carry the marker? Record
    token, surface, observed values, verdict, and reason in `proof.tsv`
    (mode `0600`). No bodies, no cookies.
  - Verdicts are formal: `CONFIRMED` = the canary executed through one
    of the channels above; `POSSIBLE` = the canary is reflected into the
    DOM but did not execute (likely CSP/escaping) — worth a manual look,
    never a finding on its own; `REJECTED` = no reflection or execution;
    `SKIPPED` = the run could not test (Playwright missing, baseline
    contains the token) with the reason recorded.
  - One fresh browser context per payload; after navigation wait 400 ms
    for async sinks to fire. On a `CONFIRMED` hit, `--shot` captures a
    screenshot of the operator's own session only.
  - If Playwright is missing, the prober prints the install hint and
    exits 127 — a skip, not a failure. Record it and leave `dm.4` `[ ]`;
    do not substitute another browser or a curl-based "proof".
  - Default 80 requests per run, hard cap 300; over 120 requires
    `--confirm-authorized`. Rate 2 req/s; `--rate 0` is rejected.
  - Stop at the first confirmed execution per surface, and at the first
    lockout / `429` / CAPTCHA signal.
  - artifact: `workspace/<target>/analyzed/xss-dom/proof.tsv`
  - artifact (only with `--shot` on a `CONFIRMED` hit): `workspace/<target>/analyzed/xss-dom/proof.png`
  - log: `workspace/<target>/logs/04d-xss-dom.log`

```python
# dm.4 prober — inline, operator-run. Save as a temp file under /tmp,
# never under skills/ or workspace/<target>/, and delete it afterwards.
# Canary-only: it sets document.title (or a console marker) via the
# traced source and reads back title + console lines. Detection is
# triple-channel (hooked window.__cbbx sink, dialog, console), with a
# baseline check on the clean page first and one fresh browser context
# per payload. It never reads cookies, storage, or tokens, and never
# contacts another host. Verdicts: CONFIRMED / POSSIBLE / REJECTED, and
# SKIPPED on a baseline hit (exit 2) or missing Playwright (exit 127
# with an install hint, not a failure).
import argparse, os, secrets, sys, time
from urllib.parse import urlsplit

def verdict_for(executed, reflected):
    """Formal verifier contract: confirmed / rejected / skipped, with a
    reason. POSSIBLE is reflected-but-not-executed: worth a manual look,
    never a finding on its own."""
    if executed:
        return ("CONFIRMED",
                "canary executed in the operator's own browser session")
    if reflected:
        return ("POSSIBLE",
                "canary reflected into the DOM but did not execute "
                "(likely CSP/escaping); not a finding alone")
    return ("REJECTED", "no reflection or execution observed")


def main():
    p = argparse.ArgumentParser(description="DOM XSS canary prober (dm.4)")
    p.add_argument("--url", required=True, help="in-scope page URL")
    p.add_argument("--scope-host", required=True)
    p.add_argument("--source", required=True,
                   choices=["hash", "search", "storage", "fragment"])
    p.add_argument("--payload-file", required=True)
    p.add_argument("--payload-line", type=int, default=1,
                   help="1-based line of the canary in --payload-file "
                        "(comments/blank lines skipped)")
    p.add_argument("--proof-out", default=None,
                   help="TSV file to append one proof row to "
                        "(proof.tsv in dm.4, replay.tsv in dm.5)")
    p.add_argument("--surface", default="",
                   help="Surface label for the proof row, e.g. "
                        "'location.hash -> innerHTML'")
    p.add_argument("--param", default="q",
                   help="traced query/storage key for --source search/storage")
    p.add_argument("--max-requests", type=int, default=80)
    p.add_argument("--rate", type=float, default=2.0)
    p.add_argument("--confirm-authorized", action="store_true")
    p.add_argument("--storage-state", default=None,
                   help="Phase 03 state file, only if the page needs auth")
    p.add_argument("--shot", default=None,
                   help="screenshot path, captured only on a CONFIRMED hit")
    a = p.parse_args()
    host = urlsplit(a.url).hostname or ""
    if host != a.scope_host:
        sys.exit("gate: host does not match scope")
    if host in ("localhost", "metadata.google.internal") \
            or host.startswith(("10.", "192.168.", "172.16.")) \
            or host == "169.254.169.254":
        sys.exit("gate: localhost/RFC-1918/metadata host not in scope")
    if a.max_requests > 300 or a.max_requests < 1:
        sys.exit("gate: max-requests must be 1..300")
    if a.max_requests > 120 and not a.confirm_authorized:
        sys.exit("gate: >120 requests requires --confirm-authorized")
    if a.rate <= 0:
        sys.exit("gate: --rate 0 rejected; use the default 2 req/s")
    token = "cbbx" + secrets.token_hex(5)  # cbbx + 10 hex chars
    marker = "HUMUS-XSS-" + token
    # payload-file holds canary lines (from payloads/canary.txt); pick ONE
    # by --payload-line. Only the token is substituted. Never add
    # exfiltration here.
    lines = [ln.strip() for ln in open(a.payload_file).read().splitlines()
             if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines:
        sys.exit("gate: no canary lines in --payload-file")
    if a.payload_line < 1 or a.payload_line > len(lines):
        sys.exit(f"gate: --payload-line must be 1..{len(lines)}")
    payload = lines[a.payload_line - 1].replace("__CANARY__", token)
    from urllib.parse import urlunsplit, quote, parse_qs, urlencode

    def inject_fragment(url, param, value):
        # Replace only the traced fragment key, preserving the query
        # string and every other fragment key; a bare fragment (no "=")
        # is replaced wholesale, like --source hash.
        parts = urlsplit(url)
        frag_params = parse_qs(parts.fragment) \
            if parts.fragment and "=" in parts.fragment else {}
        if param and param in frag_params:
            frag_params[param] = [value]
            new_fragment = urlencode(frag_params, doseq=True)
            return urlunsplit((parts.scheme, parts.netloc, parts.path,
                               parts.query, new_fragment))
        return urlunsplit((parts.scheme, parts.netloc, parts.path,
                           parts.query, quote(value, safe="")))

    parts = urlsplit(a.url)
    if a.source == "hash":
        target_url = urlunsplit((parts.scheme, parts.netloc, parts.path,
                                 parts.query, quote(payload, safe="")))
    elif a.source == "fragment":
        # The traced fragment key is passed via --param; placement
        # (query vs fragment) is preserved, never moved.
        target_url = inject_fragment(a.url, a.param, payload)
    elif a.source == "search":
        # The traced parameter name is passed via --param (default "q").
        # Other query parameters are preserved, not dropped.
        query = parse_qs(parts.query)
        query[a.param] = [payload]
        target_url = urlunsplit((parts.scheme, parts.netloc, parts.path,
                                 urlencode(query, doseq=True), parts.fragment))
    else:  # storage: seed ONLY the operator's own storage, then load clean
        target_url = a.url
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("SKIPPED playwright is not installed: "
              "pip install playwright && playwright install chromium",
              file=sys.stderr)
        sys.exit(127)
    # One fresh browser context per payload, so state from an earlier
    # payload can never leak into this run.
    hook_fired = set()
    dialog_fired = set()
    console_lines = []
    status_holder = []
    status = None
    with sync_playwright() as pw:
        try:
            browser = pw.chromium.launch()
        except Exception as exc:  # noqa: BLE001 - missing browser binary
            # Playwright installed but no Chromium executable: same graceful
            # skip as a missing Playwright — install hint, exit 127.
            if "Executable doesn't exist" in str(exc) \
                    or "playwright install" in str(exc):
                print("SKIPPED chromium is not installed: "
                      "pip install playwright && playwright install chromium",
                      file=sys.stderr)
                sys.exit(127)
            raise
        ctx = browser.new_context(
            storage_state=a.storage_state) if a.storage_state \
            else browser.new_context()
        page = ctx.new_page()
        # Triple-channel detection: a hooked window.__cbbx sink, any
        # dialog, and the console. The hook and the dialog handler only
        # record the canary marker; they never read cookies or storage.
        page.expose_function("__cbbx", lambda m: hook_fired.add(m))
        page.on("dialog",
                lambda d: (dialog_fired.add(d.message), d.dismiss()))
        page.on("console", lambda m: console_lines.append(m.text))
        page.on("response",
                lambda r: status_holder.append(r.status)
                if r.url == target_url else None)
        # Baseline check: load the clean page first and confirm the
        # fresh token appears nowhere. A token the page already contains
        # can never prove an execution.
        page.goto(a.url, wait_until="domcontentloaded")
        page.wait_for_timeout(400)
        baseline_title = page.title()
        baseline_dom = page.content()
        if token in baseline_title or marker in baseline_dom \
                or token in baseline_dom:
            print(f"SKIPPED baseline contains the token: token={token}")
            browser.close()
            sys.exit(2)
        if a.source == "storage":
            page.goto(a.url, wait_until="domcontentloaded")
            page.evaluate(
                f"sessionStorage.setItem({a.param!r}, {payload!r})")
        if a.source in ("hash", "fragment"):
            # A fragment-only change is a same-document navigation: the
            # page does not reload and page scripts do not re-run, so a
            # hash sink would never fire. Load the target URL as a fresh
            # document in a new page instead (same context, so any Phase
            # 03 storage state still applies), re-attaching the channels.
            page.close()
            page = ctx.new_page()
            page.expose_function("__cbbx", lambda m: hook_fired.add(m))
            page.on("dialog",
                    lambda d: (dialog_fired.add(d.message), d.dismiss()))
            page.on("console", lambda m: console_lines.append(m.text))
            page.on("response",
                    lambda r: status_holder.append(r.status)
                    if r.url == target_url else None)
        resp = page.goto(target_url, wait_until="domcontentloaded")
        status = resp.status if resp else None
        page.wait_for_timeout(400)  # let async sinks fire
        title = page.title()
        dom_html = page.content()
        title_hit = (title == token)
        console_hit = any(marker in line for line in console_lines)
        hook_hit = marker in hook_fired
        dialog_hit = any(marker in m for m in dialog_fired)
        executed = title_hit or console_hit or hook_hit or dialog_hit
        reflected = (token in dom_html) or (marker in dom_html)
        verdict, reason = verdict_for(executed, reflected)
        if verdict == "CONFIRMED" and a.shot:
            try:
                page.screenshot(path=a.shot)
                os.chmod(a.shot, 0o600)
            except Exception:
                pass
        browser.close()
    if status == 429 or "captcha" in title.lower():
        print("STOP lockout/429/CAPTCHA: control recorded as working")
        sys.exit(3)
    print(f"verdict={verdict} token={token} source={a.source} "
          f"status={status} title_hit={title_hit} "
          f"console_hit={console_hit} hook_hit={hook_hit} "
          f"dialog_hit={dialog_hit} reason={reason}")
    if a.proof_out:
        new_file = not os.path.exists(a.proof_out)
        with open(a.proof_out, "a", encoding="utf-8") as fh:
            if new_file:
                fh.write("token\tsurface\tstatus\ttitle_hit\tconsole_hit\t"
                         "hook_hit\tdialog_hit\tverdict\treason\n")
            fh.write("\t".join([token, a.surface or a.source, str(status),
                                str(title_hit), str(console_hit),
                                str(hook_hit), str(dialog_hit),
                                verdict, reason]) + "\n")
        os.chmod(a.proof_out, 0o600)
    time.sleep(1.0 / a.rate)
    sys.exit(0 if verdict == "CONFIRMED" else 1)

if __name__ == "__main__":
    main()
```

Run it (one traced candidate at a time; the script writes one `proof.tsv`
row per run):

```bash
/usr/bin/python3 /tmp/dm4-prober.py \
  --url "https://app.example.com/search" \
  --scope-host app.example.com --source hash \
  --payload-file skills/04d-xss-dom/payloads/canary.txt --payload-line 1 \
  --surface "location.hash -> innerHTML" \
  --proof-out "$BASE/analyzed/xss-dom/proof.tsv" \
  --rate 2 --max-requests 80 \
  >> "$BASE/logs/04d-xss-dom.log" 2>&1
```

Notes on the proof:

- A title change, console marker, hooked `__cbbx` fire, or dialog
  carrying the exact token, on the in-scope domain, in your own session,
  is a `CONFIRMED` execution. A payload that merely appears in the DOM as
  text is `POSSIBLE` — reflected but not executed, never a finding alone.
  `REJECTED` means no reflection or execution was observed.
- `--shot "$BASE/analyzed/xss-dom/proof.png"` captures a screenshot only
  on a `CONFIRMED` hit, of the operator's own session.
- If the page's CSP blocks the payload, that is a kill-list entry
  (`CSP-blocked`), not a finding — record it in `dm.5` and move on.
- If the sink renders the canary as inert text, the trace is HTML-only
  with no script-capable sink — kill-list, not a finding.
- Never screenshot another user's data, and never replay a confirmed
  payload against a different surface to "see what else it does".

### dm.5 Clean replay, kill-list, verify + report

- [ ] `dm.5` Clean replay, apply the kill-list, verify artifacts, write the summary
  - Replay each `dm.4` confirmed candidate once, cleanly: fresh browser
    context, same traced source, same token shape with a new token.
    Record the result in `replay.tsv`. A candidate that fails clean replay
    is demoted to N/A — never reported as a finding.
  - The prober generates a fresh token on every run, so replaying with the
    same command and `--proof-out .../replay.tsv` is already a clean replay
    with a new token:

```bash
/usr/bin/python3 /tmp/dm4-prober.py \
  --url "https://app.example.com/search" \
  --scope-host app.example.com --source hash \
  --payload-file skills/04d-xss-dom/payloads/canary.txt --payload-line 1 \
  --surface "location.hash -> innerHTML" \
  --proof-out "$BASE/analyzed/xss-dom/replay.tsv" \
  --rate 2 --max-requests 80 \
  >> "$BASE/logs/04d-xss-dom.log" 2>&1
```
  - Apply the kill-list to every remaining candidate. Each entry is N/A
    with a reason, never a finding:
    - self-only execution (fires only for the operator's own stored value
      that no other user can set or view)
    - CSP-blocked injection
    - HTML-only with no script-capable sink
    - patched sanitizer version (sanitizer current and correctly applied)
    - framework auto-escaping (value reaches the sink only through an
      escaped path)
    - reflected XSS on an unauthenticated static / logout / 404 page
    - history.pushState / replaceState alone (the API does not load the
      URL; no consumer renders or navigates on the pushed URL)
    - `POSSIBLE` verdict (reflected into the DOM but did not execute) —
      never a finding alone; keep as a candidate for a manual look only
  - Gate 0 validation — before writing the summary, answer all three
    for each `CONFIRMED` candidate, in canary-only terms:
    1. What can the attacker DO right now? State the concrete action the
       canary proves: JavaScript executing in the victim's browser
       session on the target domain (title/marker/hook/dialog fire).
       "An alert box appears" is not sufficient — state what the
       execution represents in terms of access on this surface.
    2. What does the victim LOSE? Name something real: session control
       (account takeover), sensitive data, money (an action performed
       without consent), or trust (credential phishing via DOM
       manipulation). If the victim is an unauthenticated user on a
       public page with no session, quantify what that user's browser is
       exposed to. If nothing real is lost, the candidate is not a
       finding.
    3. Can it be reproduced in 10 minutes from scratch? The PoC must be
       a self-contained URL or step sequence any reviewer can follow
       without prior setup, firing in a current browser without special
       configuration. If it only works in an outdated browser or needs a
       specific extension installed, it is not report-ready.
  - Confirm every produced artifact exists and is non-zero; check
    `proof.tsv` / `replay.tsv` are mode `0600`.
  - Write `reports/xss-dom-summary.md` from local artifacts only.
  - Mark `dm.1`–`dm.5` `[x]` only when their artifacts exist and are
    verifiable. Leave non-applicable steps `[ ]` with `N/A: <reason>`.
  - Redact cookies and tokens; report the sink path, not the secret.
  - Stop. Do not start another phase.
  - artifact: `workspace/<target>/reports/xss-dom-summary.md`
  - log: `workspace/<target>/logs/04d-xss-dom.log`

Final checks:

```bash
/usr/bin/find "$BASE/analyzed/xss-dom" -type f -size 0 -print
/usr/bin/wc -l "$BASE/analyzed/xss-dom/"*.tsv
/usr/bin/grep -c '^' "$BASE/logs/04d-xss-dom.log"
/usr/bin/stat -c '%a %n' "$BASE/analyzed/xss-dom/proof.tsv" "$BASE/analyzed/xss-dom/replay.tsv" 2>/dev/null
```

## Checklist append block

Run once in `dm.1`. It appends the same items used above, so the reviewer can
verify paths.

```bash
BASE="workspace/app.example.com"
[ -f "$BASE/checklist.md" ] || : > "$BASE/checklist.md"

if ! /usr/bin/grep -q '`dm.1`' "$BASE/checklist.md"; then
  /usr/bin/printf '%s\n' \
    '' '## DOM XSS — DOM-based XSS' \
    '- [ ] `dm.1` Initialize workspace, confirm authorization, load prior evidence' \
    '  - artifact: `workspace/<target>/analyzed/xss-dom/scope.md`' \
    '  - log: `workspace/<target>/logs/04d-xss-dom.log`' \
    '- [ ] `dm.2` Map sinks and sources in Phase 02 analyzed JS' \
    '  - artifact: `workspace/<target>/analyzed/xss-dom/sinks.tsv`' \
    '  - log: `workspace/<target>/logs/04d-xss-dom.log`' \
    '- [ ] `dm.3` Trace which tainted source reaches which sink' \
    '  - artifact: `workspace/<target>/analyzed/xss-dom/traces.tsv`' \
    '  - log: `workspace/<target>/logs/04d-xss-dom.log`' \
    '- [ ] `dm.4` Prove execution with a canary payload per traced candidate' \
    '  - artifact: `workspace/<target>/analyzed/xss-dom/proof.tsv`' \
    '  - artifact (only with `--shot` on a `CONFIRMED` hit): `workspace/<target>/analyzed/xss-dom/proof.png`' \
    '  - log: `workspace/<target>/logs/04d-xss-dom.log`' \
    '- [ ] `dm.5` Clean replay, apply the kill-list, verify artifacts, write the summary' \
    '  - artifact: `workspace/<target>/reports/xss-dom-summary.md`' \
    '  - log: `workspace/<target>/logs/04d-xss-dom.log`' \
    >> "$BASE/checklist.md"
fi
```

## Reporting

`reports/xss-dom-summary.md` must be reproducible from local artifacts:

```markdown
# DOM XSS Summary — <target>

- Program: <program name>, scope entry `<host>`
- Authorization: <policy clause or report reference>
- Result: confirmed | not confirmed | partially verified
- Primary sink: <sink and step id, e.g. innerHTML via location.hash, dm.4>

## Confirmed

| # | Source | Sink | Evidence | Observed | Verdict | Confidence |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | `location.hash` | `innerHTML` | `analyzed/xss-dom/proof.tsv` | title became canary token | CONFIRMED | high |

## Gate 0 validation (per confirmed finding)

- What can the attacker DO: <concrete action the canary proves>
- What does the victim LOSE: <session control / data / money / trust, or why nothing real is lost>
- Reproducible in 10 minutes from scratch: <yes, with the self-contained PoC URL/steps | no, and why>

## Possible (reflected, did not execute — not findings)

- <candidate>: <reason, e.g. CSP/escaping neutralized the canary>

## Candidates (not confirmed)

- ...

## Kill-list (N/A with reason)

- <candidate>: <reason, e.g. CSP-blocked injection>

## Data handling

- Customer data accessed: none
- Redactions applied: cookies, tokens, identifiers, values

## Limitations

- Out-of-scope hosts skipped: ...
- Rate limits, CAPTCHAs, or lockouts encountered: ...
- Sinks not traced (top-10 cap): ...
```

Do not include cookies, bearer tokens, `localStorage` values, or secret
values. State severity only where the evidence supports it; "confirmed
with a canary title change in my own session" is stronger than "sink
found in source". Submit through the program's channel and keep the local
evidence directory private.

## Failure handling

- Authorization or scope unclear: stop before `dm.2`, leave items unchecked.
- Policy forbids active XSS testing: run `dm.2`–`dm.3` (static only),
  record the policy clause, and leave `dm.4` `[ ]` with that reason.
- Unreachable target / missing Phase 02 inputs: stop, record the reason,
  leave items `[ ]`. Do not re-collect JavaScript here.
- Lockout / `429` / CAPTCHA: stop immediately, record the control as
  working, and do not attempt to defeat it.
- No sinks found: remaining steps N/A with reason, still write the summary.
- Candidate failing clean replay: demote to N/A, never report.
- Playwright missing: the prober exits 127 with an install hint — a skip,
  not a failure. `dm.4` stays `[ ]` with that reason; do not substitute
  another proof method.
- Baseline contains the token: the prober exits 2 (`SKIPPED`). Generate a
  new token and re-run; never claim an execution on a tainted token.
- Any non-zero script exit: keep the item unchecked, log the reason, and
  do not fabricate artifacts.

## Limitations

- Static tracing is regex- and reading-based; minified or dynamically
  generated code can hide a flow, and a traced flow can be a false
  positive until `dm.4` proves it.
- Only the top 10 candidates reach `dm.4`; the rest are listed, not tested.
- `postMessage` XSS and Trusted Types bypasses are separate skills
  (`04f`, `04e`) and are not proven here.
- A canary proves execution in the operator's own session on the tested
  surface; it says nothing about exploitability for another user, which
  the kill-list (self-only execution) explicitly excludes.
- Findings are only as good as the observed marker. A payload visible in
  the DOM as inert text is not execution.
- A `POSSIBLE` verdict (reflected but not executed) is not a finding; it
  only marks a candidate for a manual look.