---
name: xss-postmessage
description: Tests postMessage cross-origin messaging on an authorized bug bounty or penetration-test target for XSS via missing or weak origin checks, covering origin-check audit from the sink map, canary-only message delivery from operator-controlled origins, origin-spoof variants where the check is weak, and clean-replay confirmation.
mode: active
---

# postMessage XSS

## Objective

Find and prove a postMessage XSS weakness within one authorized bug bounty or
penetration-test target. A finding is proven by a minimal, reproducible delta:
a canary message sent from an origin the operator controls reaches a dangerous
sink in the target page and executes there — observed as a title change or a
console marker inside the operator's own Playwright session — and the same
canary fails clean replay from a non-matching origin, or succeeds only because
the origin check is weak. A handler that echoes received data back with
`event.source.postMessage(...)` is also recorded as an echo-back detection
signal (`pm.3`): whether the canary token round-trips to the
operator-controlled sender window. Echo-back alone is not a finding — it
proves the handler returns operator-controlled data to the sender, not that
the data executes; only a title change or console marker plus clean replay
confirms execution.

Do not chase flags, planted artifacts, or challenge goals. This skill targets
real programs: the impact is script execution in the target's origin, in the
session of a user who visits a page that embeds the target, and the evidence is
a canary execution, not captured data.

This is an active, single-target skill. Run it only against a host that the
program lists in scope and for which you have authorization for active
client-side testing. Do not chain into another phase.

Reflected, stored, DOM, mutation-based (mXSS), and sanitizer-bypass XSS are
covered by the sibling `04*` skills; this skill covers only the postMessage
receiver surface. Sender-side `postMessage(data, '*')` data leakage is an
observation to note, not a finding of this skill.

## Rules of engagement

Read `AGENTS.md` and the program policy first. These rules narrow them.

### Policy gate — AGENTS.md §1

`AGENTS.md` §1 says discovery is read-only and forbids exploiting, fuzzing,
brute-forcing, bypassing authentication, and sending destructive requests. This
skill is active by design: it sends messages into the target page and observes
execution. It therefore runs **only** under the same policy-gate treatment as
the Phase 03 skills:

- Authorization is a precondition. Record the program name, the in-scope entry,
  and the policy clause that permits active client-side / DOM testing in `pm.1`
  and in `workspace/<target>/analyzed/xss-postmessage/scope.md` before any active request. If any is
  missing, stop after the static audit in `pm.2` and do not send a message.
- If the policy permits read-only review but not active testing, `pm.3` and
  `pm.4` are skipped, every handler is recorded as a candidate only, and the
  report says so.
- Stay inside the listed scope and the policy's exclusions. Out-of-scope hosts,
  uncovered wildcards, and third-party services are off limits.
- Host must match scope. Refuse `localhost`, RFC-1918, link-local, and
  cloud-metadata hosts (`169.254.169.254`, `metadata.google.internal`) unless
  the host is explicitly listed in `scope.md`.
- Never use a real user's session, account, or data. The target page is loaded
  in the operator's own Playwright Chromium session only.
- Messages are sent only from origins the operator controls: a sender page
  served locally by the prober, or a domain the operator owns. Never send a
  message from, or through, a third party's origin.
- Canary-only payloads. A payload may only set `document.title` to a unique
  token or write a console marker in the operator's own session. No cookie,
  `localStorage`, or token exfiltration; no `fetch` to an external collector;
  no keylogging; no payload that writes to another user's data. See `pm.3`.
- Stop at the first lockout, `429`, or CAPTCHA signal, and at the first
  confirmed execution per surface. Continued messages after a hit add risk
  without adding evidence.
- Do not solve, purchase, or outsource CAPTCHAs. If a control blocks the flow,
  record it and stop.
- Do not social-engineer a real admin or any real user into opening a page.
  No victim is ever involved: the "victim" page is the operator's own browser.
- Treat tokens and canary markers as sensitive: write them to `0600` files
  under `analyzed/xss-postmessage/`, never print them in chat or reports beyond
  the token prefix, and never replay them against another host.
- Log redacted counts and booleans. Do not paste message bodies, cookies, or
  tokens into the log, chat, or report.
- Report through the program's channel, never publicly, and follow its
  disclosure timeline.

## Inputs

- `<target>`: authorized lowercase hostname, for example `app.example.com`.
- Base URL in scope, for example `https://app.example.com`.
- `workspace/<target>/` prepared by an earlier phase; create missing
  subdirectories here if needed.
- Phase 02 outputs: `analyzed/` JS containing `addEventListener('message')`
  handlers, and the sink map from `04d` if it ran (dangerous sinks:
  `innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`, `eval`,
  `Function`, string `setTimeout`, `location` assignment,
  `dangerouslySetInnerHTML`, jQuery `.html()`).
- Playwright + Chromium; Python 3 standard library only for the prober.

Tooling check (redirect to the phase log):

```bash
BASE="workspace/app.example.com"
/usr/bin/mkdir -p "$BASE/logs" "$BASE/analyzed/xss-postmessage" "$BASE/reports"
{
  /usr/bin/python3 -c 'import playwright; print("playwright ok")'
  /usr/bin/python3 -c 'import sys; print("python", sys.version.split()[0])'
} >> "$BASE/logs/04f-xss-postmessage.log" 2>&1
```

If Playwright is missing, record the failure, run `pm.2` statically, and stop
before `pm.3`. The prober itself exits 127 with `verdict=skipped
reason=playwright-not-installed` (see `pm.3`) — a skip, not a failure.
Never install silently.

## Read first

1. `AGENTS.md`
2. `workspace/<target>/checklist.md` (existing items only; do not overwrite)
3. `workspace/<target>/analyzed/xss-postmessage/scope.md` (program, scope entry, policy clause)
4. `workspace/<target>/analyzed/` — JS bundles and any sink map from `04d`
   (`reports/js_audit_summary.md` if present)

## Output contract

| Path | Contents |
| --- | --- |
| `workspace/<target>/analyzed/xss-postmessage/scope.md` | Program, scope entry, policy clause, run canary token |
| `workspace/<target>/analyzed/xss-postmessage/handlers.tsv` | One row per `message` handler: file, line, check verbatim, sink, echo-back (`event.source.postMessage` use) |
| `workspace/<target>/analyzed/xss-postmessage/canary-results.tsv` | Per-message send: sender origin, payload id, observed marker, echo-back (`echo-back` if the canary round-tripped to the sender window, else `none`) |
| `workspace/<target>/analyzed/xss-postmessage/spoof-results.tsv` | Origin-spoof variant results (only where the check is weak); same columns as `canary-results.tsv`, including `echo_back` |
| `workspace/<target>/analyzed/xss-postmessage/replay.tsv` | Clean-replay verdicts per candidate |
| `workspace/<target>/reports/xss-postmessage-summary.md` | Findings, evidence paths, limitations |
| `workspace/<target>/logs/04f-xss-postmessage.log` | Redacted operational log |
| `workspace/<target>/checklist.md` | Appended `pm.1`–`pm.5` items |

Checklist items are prefixed `pm.` so they never collide with other skills.

## Scripts

| Script | Purpose |
| --- | --- |
| `scripts/pm_probe.py` | Serves a controlled sender page locally, sends canary postMessage payloads from the operator's origin, observes title/console markers in the operator's own Playwright session; records per-message echo-back (canary round-trip via `event.source.postMessage`); prints one `verdict=<confirmed\|rejected\|skipped> reason=<reason>` line per run; rate-limited, `0600` results |

Payloads ship as data files so `SKILL.md` stays short:

| File | Purpose |
| --- | --- |
| `payloads/canary-html.txt` | HTML canary strings (title-set / console-marker only) |
| `payloads/canary-json.txt` | JSON-envelope canaries for widget-style handlers (`display.details[0].html`, `html`, `content`) |
| `payloads/canary-url.txt` | URL canaries for `location` / `src` / `href` sinks (`javascript:` title-set only) |

Every payload contains the placeholder `__TOKEN__`, replaced per message with
a unique canary token. No payload exfiltrates anything.

## Triage map

Start with the observation you already have; do not run every technique.

| Observation | First technique | Step |
| --- | --- | --- |
| Handler with no origin check, `event.data` reaches a sink | Canary send | `pm.3` |
| Handler echoes received data with `event.source.postMessage(...)` | Echo-back probe (canary round-trip) | `pm.3` |
| Check uses `.includes()` / `.startsWith()` on `event.origin` | Origin-spoof variant | `pm.4` |
| Check uses `.endsWith()` without a leading dot | Origin-spoof variant | `pm.4` |
| Check reads `event.data.origin` / `event.data.source`, not `event.origin` | Spoof the data field | `pm.4` |
| Check runs after the sink, or only for some message types | Canary send per message type | `pm.3` |
| Sink sanitizes / encodes before use, or check is strict `===` | Kill-list, N/A | `pm.5` |
| No `addEventListener('message')` in any bundle | Stop, N/A | `pm.2` |
| Handler only ever receives messages from its own origin | Self-only, N/A | `pm.5` |

## Origin-check taxonomy

Record the check expression verbatim for every handler. Classify it before
sending anything.

| Check shape | Verdict | Example |
| --- | --- | --- |
| No check at all | Candidate | handler reads `event.data` unconditionally |
| `event.origin === 'https://trusted.example.com'` (exact) | Kill-list, N/A | strict equality against the expected origin |
| `event.origin` against an allowlist with `===` / `includes` on the list, not the origin | Kill-list, N/A | `ALLOWED_ORIGINS.includes(event.origin)` |
| `event.origin.includes('trusted.com')` | Weak — spoofable | `https://trusted.com.attacker-controlled.example` passes |
| `event.origin.startsWith('https://trusted.com')` | Weak — spoofable | `https://trusted.com.attacker-controlled.example` passes |
| `event.origin.endsWith('trusted.com')` (no leading dot) | Weak — spoofable | `https://eviltrusted.com` passes |
| `event.origin.endsWith('.trusted.com')` | Weak unless the parent domain itself is also allowed exactly | `https://trusted.com.attacker-controlled.example` does not pass; a subdomain the operator does not control is still out of reach — test only from origins the operator controls |
| Check on `event.data.origin` / `event.data.source` | Weak — attacker-controlled field | set the field in the message body |
| `event.origin` compared to a value from the message or the DOM | Weak — attacker-controlled | check is not anchored to a constant |
| Check after the sink executes, or only on one branch | Candidate for the unguarded branch | record which branch the check guards |
| `event.source` / `event.origin` checked against `location.origin` of an iframe the sender controls | Not a check | any embedder passes |

The textbook weak-check case is the CleverTap Web SDK pattern: the listener
checked `event.origin` with `.includes('clevertap.com')`, so a message from
`dashboard.clevertap.com.attacker-controlled.example` passed, and the
`display.details[0].html` field was assigned to `element.innerHTML` without
filtering. That is the shape to look for — a substring check plus an unsanitized
HTML sink — not a payload to copy.

## Sink taxonomy

| Sink | What the canary proves |
| --- | --- |
| `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` | HTML parsing + inline-handler execution |
| `eval`, `Function`, string `setTimeout`/`setInterval` | Code execution from message data |
| `location`, `location.href` assignment | Navigation / `javascript:` execution |
| `src` / `href` assignment | `javascript:` / `data:text/html` execution (where the element allows it) |
| `dangerouslySetInnerHTML`, jQuery `.html()` | Same as `innerHTML` through the framework |
| `textContent`, `innerText`, `setAttribute` (non-URL) | No execution — record as N/A, not a finding |

A handler that reaches only `textContent` is not XSS. A handler whose sink is
behind `DOMPurify.sanitize` (current, default config) or an encoder is
kill-listed in `pm.5`, not reported.

## Phase steps

### pm.1 Initialize, confirm scope, load prior evidence

- [ ] `pm.1` Initialize workspace, confirm authorization, load prior evidence
  - Normalize `<target>`; reject `/`, `..`, whitespace, and shell metacharacters.
  - Require the workspace to be exactly `workspace/<target>`.
  - Record the program name, scope entry, and authorization/policy reference in
    `scope.md` and in the log before sending an active request. If the policy
    does not permit active client-side testing, stop after `pm.2`.
  - Confirm the host is in scope; refuse `localhost`, RFC-1918, link-local,
    and metadata hosts unless explicitly listed in `scope.md`.
  - Create `analyzed/xss-postmessage/`, `reports/`, and `logs/` if absent.
  - Append the `pm.1`–`pm.5` items only if `pm.1` is not already present.
  - Read prior JS findings and any sink map; list candidate pages that host a
    `message` listener without requesting them yet.
  - artifact: `workspace/<target>/analyzed/xss-postmessage/scope.md`
  - log: `workspace/<target>/logs/04f-xss-postmessage.log`

```bash
TARGET="app.example.com"          # replace with the authorized target
BASE_URL="https://app.example.com" # replace with the in-scope base URL
BASE="workspace/$TARGET"
LOGLINE="$(/usr/bin/date -u +%FT%TZ) phase=04f skill=xss-postmessage target=$TARGET"
/usr/bin/mkdir -p "$BASE/logs" "$BASE/analyzed/xss-postmessage" "$BASE/reports"
/usr/bin/printf '%s step=pm.1 scope=recorded base=%s\n' "$LOGLINE" "$BASE_URL" \
  >> "$BASE/logs/04f-xss-postmessage.log"
```

### pm.2 Audit origin-check expressions from the sink map

Work locally on the Phase 02 JS only. No requests in this step.

- [ ] `pm.2` Audit every `message` handler: origin check, sink, data flow
  - Grep all collected JS for `addEventListener('message'` and
    `addEventListener("message"` (also `onmessage` assignments).
  - For each handler record: handler location `file:line`, the origin-check
    expression verbatim (or `none`), the sink it guards (`innerHTML`, `eval`,
    `location` assignment, and so on), and the `event.data` field path that
    reaches the sink (for example `event.data.display.details[0].html`).
  - Classify each check with the taxonomy above: strict, weak, missing,
    misplaced, or attacker-controlled.
  - Record echo-back: whether the handler calls `event.source.postMessage(...)`
    with received data (or a value derived from it), and what it echoes. A
    handler that echoes is an echo-back probe target in `pm.3` — the signal is
    whether the canary token round-trips to the operator-controlled sender
    window. Never record or use real data here; the echoed value under test is
    always the operator's own canary. (Adapted from
    elementalsouls/Claude-BugHunter `skills/hunt-xss`, Chain 5:
    `event.source.postMessage(stolenData, '*')` — here the "stolen data" is
    replaced by the canary token only, and the receiver is the operator's own
    sender page, never an attacker's page.)
  - Note the sanitizer in front of the sink, if any (`DOMPurify.sanitize`,
    text encoding, allowlist of tags), and the page URL that loads the bundle.
  - Write one row per handler to `analyzed/xss-postmessage/handlers.tsv`.
  - If no handler exists, stop: mark `pm.3`–`pm.4` N/A with reason
    `no postMessage handlers found`, leave them `[ ]`, and go to `pm.5`.
  - artifact: `workspace/<target>/analyzed/xss-postmessage/handlers.tsv`
  - log: `workspace/<target>/logs/04f-xss-postmessage.log`

```bash
/usr/bin/grep -rn --include='*.js' -e "addEventListener(['\"]message['\"]" \
  -e 'onmessage\s*=' "$BASE/analyzed/" \
  >> "$BASE/logs/04f-xss-postmessage.log" 2>&1 || true
/usr/bin/wc -l "$BASE/analyzed/xss-postmessage/handlers.tsv"
```

`handlers.tsv` columns (tab-separated, one row per handler):

```text
handler_id  file  line  check_verbatim  check_class  sink  data_field_path  echo_back  page_url  notes
```

`echo_back` is `yes` if the handler calls `event.source.postMessage(...)`
with received data (or a value derived from it), otherwise `no`.

`check_class` is one of: `strict`, `allowlist`, `weak-includes`,
`weak-startswith`, `weak-endswith`, `weak-data-field`, `misplaced`, `none`.
Record the check expression verbatim — never paraphrase it. A paraphrased
`includes()` looks like a strict check in the report.

What to look for:

- **No check:** the handler reads `event.data` and assigns it to a sink
  without touching `event.origin`. Any origin reaches the sink.
- **Substring check:** `.includes()`, `.startsWith()`, `.endsWith()`,
  `.indexOf(...) !== -1`, or a regex without anchors on `event.origin`.
- **Wrong field:** the check reads `event.data.origin`, `event.data.source`,
  or a DOM value instead of `event.origin`.
- **Late check:** the sink runs before the check, or the check guards only one
  `event.data.type` branch while another branch sinks freely.
- **Trusted-vendor pattern:** an embedded chat/analytics widget SDK listens
  for messages and renders an HTML field — the vendor's origin check is the
  check under test, and the widget's sink is the sink under test.

### pm.3 Send canary messages from a controlled sender origin

Only after `pm.1` confirmed the policy permits active testing. The sender is
the operator's own page served locally by the prober; the receiver is the
target page loaded in the operator's own Playwright Chromium session. No real
user is involved at any point.

- [ ] `pm.3` Send canary messages from a controlled sender origin, record sink reach
  - For each handler from `pm.2` whose check is missing, weak, misplaced, or
    attacker-controlled, send the canary payloads for its sink shape.
  - Default 80 messages per run, hard cap 300; more than 120 requires
    `--confirm-authorized`. Default rate 2 messages/second; `--rate 0` is
    rejected by the script.
  - Canary-only payloads: a unique token per message that changes
    `document.title` or writes a console marker in the operator's own session.
    No cookie, `localStorage`, or token exfiltration; no `fetch` to an external
    collector; no keylogging; no write to another user's data.
  - The prober first tries the iframe variant (sender page embeds the target
    page); if framing is blocked (`X-Frame-Options` / CSP `frame-ancestors`),
    it falls back to the `window.open` popup variant.
  - Record per message: sender origin, payload id, target page, observed
    marker (`title-change`, `console-marker`, or `none`), echo-back, and the token.
  - Echo-back probe: the sender page listens for messages posted back to it.
    When a handler echoes received data with `event.source.postMessage(...)`,
    the prober records `echo_back=echo-back` for that message if the canary
    token round-trips to the operator-controlled sender window within the
    settle window, otherwise `echo_back=none`. The echoed value is the
    canary the operator sent — never real data, never a cookie or token — and
    the receiving window is the operator's own sender page. Echo-back is a
    detection signal, not a finding: it proves the handler processes and
    returns operator-controlled data across origins, which strengthens a
    candidate whose canary also executes, but an echo on its own (no
    title-change / console-marker) is recorded as a signal in
    `canary-results.tsv`, never reported as XSS.
  - A `title-change` or `console-marker` from the operator's own session is a
    candidate, not yet a finding — it still needs `pm.5` clean replay.
  - Stop at the first confirmed execution per surface, and at the first
    lockout / `429` / CAPTCHA signal.
  - artifact: `workspace/<target>/analyzed/xss-postmessage/canary-results.tsv`
  - log: `workspace/<target>/logs/04f-xss-postmessage.log`

```bash
/usr/bin/python3 skills/04f-xss-postmessage/scripts/pm_probe.py \
  --target-page "$BASE_URL/page-with-listener" \
  --payloads skills/04f-xss-postmessage/payloads \
  --scope-file "$BASE/analyzed/xss-postmessage/scope.md" \
  --out "$BASE/analyzed/xss-postmessage/canary-results.tsv" \
  --max-messages 80 --rate 2 \
  >> "$BASE/logs/04f-xss-postmessage.log" 2>&1
```

Canary payload shapes (from `payloads/*.txt`, `__TOKEN__` replaced per message):

- HTML sink: `<img src=x onerror="document.title='HUMUS-PM-__TOKEN__'">` —
  fires only if the string is parsed as HTML and inline handlers run.
- HTML sink, second shape: `<svg onload="console.log('HUMUS-PM-CANARY __TOKEN__')">` —
  fires only if the string is parsed as HTML.
- JSON-envelope sink: the same HTML canary placed in the field the handler
  reads (`display.details[0].html`, `html`, `content`). The prober parses the
  payload file's JSON envelope and sends it as an object, so the handler
  receives the structure it reads — a JSON string would never reach the field.
- URL sink: `javascript:document.title='HUMUS-PM-__TOKEN__'` — fires only if
  the string is assigned to `location` / `href` and executed as script.

Read only the summary:

```bash
/usr/bin/awk -F'\t' 'NR > 1 {print $6}' \
  "$BASE/analyzed/xss-postmessage/canary-results.tsv" | sort | uniq -c
/usr/bin/awk -F'\t' 'NR > 1 {print $7}' \
  "$BASE/analyzed/xss-postmessage/canary-results.tsv" | sort | uniq -c
```

(`$6` is `observed`, `$7` is `echo_back`.)

Verifier verdict (formal return contract of `pm_probe.py`, adapted from
shuvonsec/claude-bug-bounty `bughunter/tools/verifiers/xss.py` and
`bughunter/tools/verifiers/base.py` — `confirmed` / `rejected` / `skipped`,
where `skipped` is neither a pass nor a fail): every run prints one
`verdict=<verdict> reason=<reason>` line to stdout, and the exit code carries
the same verdict:

| Exit | Verdict | Meaning |
| --- | --- | --- |
| 0 | `confirmed` | A canary executed (`reason=canary-executed`) — candidate for `pm.5` |
| 1 | `rejected` | No canary executed (`reason=no-canary-executed`) — oracle did not fire |
| 3 | `skipped` | All sends errored / browser run failed (`reason=all-sends-errored`) — unverified lead, not a pass or a fail |
| 127 | `skipped` | Playwright not installed (`reason=playwright-not-installed`) — install hint printed to stderr, run `pm.2` only; not a failure |
| 2 | — (no verdict) | Usage / policy-gate error — the invocation was invalid, not a verification result |
| 130 | — (no verdict) | Interrupted |

Interpretation:

- `title-change` or `console-marker`: the canary executed in the target
  origin. Candidate — go to `pm.5`.
- `echo-back` with `observed=none`: the handler returned the canary to the
  sender window but it did not execute at a sink. Detection signal only —
  record it, do not report it as a finding.
- `echo-back` with `title-change` / `console-marker`: the handler both echoes
  and executes — note both in the report; the finding still needs `pm.5`
  clean replay.
- `none` for every payload: the sink did not execute the canary. Record the
  handler as not confirmed; do not escalate the payload.
- A marker that appears without a matching send (stale token, wrong page) is
  contamination, not a finding — discard it and re-run with a fresh token.

### pm.4 Test origin-spoof variants only where the check is weak

Only for handlers classified weak in `pm.2`, and only from origins the
operator controls. Never register or use a domain to impersonate the program,
and never send from a third party's origin.

- [ ] `pm.4` Test origin-spoof variants against weak checks, from operator-controlled origins only
  - For an `.includes()` / `.startsWith()` check on `trusted.example`, send
    from an operator-controlled origin that embeds the trusted string, for
    example `https://trusted.example.<operator-domain>` — only if the operator
    owns `<operator-domain>`.
  - For an `.endsWith('trusted.example')` check without a leading dot, send
    from an operator-controlled origin that ends with the trusted string, for
    example `https://eviltrusted.example` — only if the operator owns it.
  - For a check on `event.data.origin` / `event.data.source`, send from the
    plain controlled origin with the expected value set in the data field.
  - If the operator controls no origin that satisfies the bypass shape, mark
    this step N/A with reason `no operator-controlled spoof origin available`
    and record the bypass as theoretical in the report — do not claim it
    confirmed.
  - Same canary-only payloads, same bounds as `pm.3` (shared 300-message hard
    cap across `pm.3` + `pm.4`). Stop at the first confirmed execution.
  - artifact: `workspace/<target>/analyzed/xss-postmessage/spoof-results.tsv`
  - log: `workspace/<target>/logs/04f-xss-postmessage.log`

Dump the sender page, deploy it on the operator-controlled origin that
satisfies the weak check's shape, then run the prober against the deployed
page. `--sender-origin` alone only labels results — without
`--external-sender-url` the sender page is served locally at `127.0.0.1`
and the "spoof" proves nothing.

```bash
# 1. Dump the sender page (exits after writing; sends nothing):
/usr/bin/python3 skills/04f-xss-postmessage/scripts/pm_probe.py \
  --dump-sender-page "$BASE/analyzed/xss-postmessage/sender-page.html"

# 2. Deploy sender-page.html on the operator-controlled origin, e.g.
#    https://trusted.example.operator.example/sender-page.html
#    (the operator must own that origin; never deploy on someone else's).

# 3. Run against the deployed sender page:
/usr/bin/python3 skills/04f-xss-postmessage/scripts/pm_probe.py \
  --target-page "$BASE_URL/page-with-listener" \
  --payloads skills/04f-xss-postmessage/payloads \
  --sender-origin "https://trusted.example.operator.example" \
  --external-sender-url "https://trusted.example.operator.example/sender-page.html" \
  --scope-file "$BASE/analyzed/xss-postmessage/scope.md" \
  --out "$BASE/analyzed/xss-postmessage/spoof-results.tsv" \
  --max-messages 40 --rate 2 --confirm-authorized \
  >> "$BASE/logs/04f-xss-postmessage.log" 2>&1
```

Replace `trusted.example.operator.example` with a real operator-controlled
origin that matches the weak check's shape. If no such origin exists, do not
run this step. A bypass demonstrated from an origin the operator does not
control is not a demonstration — it is someone else's origin.

### pm.5 Clean replay, kill-list, verify, report

- [ ] `pm.5` Clean replay, apply the kill-list, verify artifacts, write the summary
  - Clean replay: re-send each candidate canary once, with a fresh token,
    from the same sender origin. A candidate that fails replay is demoted to
    N/A — never report it.
  - Gate 0 — answer all three before writing the report (adapted from
    elementalsouls/Claude-BugHunter `skills/hunt-xss`, Gate 0 Validation;
    answered from the operator's own session only — no real victim, no
    exfiltrated data):
    1. **What can the attacker DO right now?** State the concrete action the
       execution represents: script running in the target origin in a visitor's
       session — e.g. "the canary set `document.title` in the target origin,
       which means arbitrary script in that origin can read the session's
       same-origin state and act as the user on the target". A title change or
       console marker on its own is not sufficient — state what the marker
       represents in terms of access.
    2. **What does the victim LOSE?** Name something real: session control
       (account takeover), sensitive data, money (an action performed without
       consent), or trust (phishing via DOM manipulation). If the page has no
       authenticated session, quantify what that visitor's browser exposes
       instead of claiming a session loss.
    3. **Can it be reproduced in 10 minutes from scratch?** There must be a
       self-contained step sequence (sender page + target page + canary) any
       reviewer can follow in a current browser without special setup. If it
       only works in an outdated browser or needs a specific extension, it is
       not reportable as confirmed.
    - If any answer is "nothing", "no session / no loss", or "not
      reproducible", demote the candidate to N/A with the reason and do not
      report it as a finding. Do not claim Critical without demonstrating the
      terminal impact (account takeover / token theft / privilege escalation);
      file as Medium otherwise.
  - Negative control: send the same canary from an origin that must fail the
    check (for a strict-check handler, any non-matching origin). If the
    negative control executes, the check is not what you think it is — record
    that, do not report the original candidate as a clean finding.
  - Apply the kill-list. Each of these is N/A with a reason, never a finding:
    - correct origin check (`===` against the exact expected origin, or an
      allowlist checked with exact equality)
    - sink that sanitizes or encodes before use (`DOMPurify.sanitize` with a
      current default config, HTML-encoding, `textContent`)
    - self-only execution (the handler only ever processes messages from its
      own origin, for example same-origin iframes the app controls)
    - CSP-blocked injection (the canary reached the sink but the page's CSP
      blocked inline-handler execution — record the CSP directive)
  - Confirm every produced artifact exists and is non-zero.
  - Write `reports/xss-postmessage-summary.md` from local artifacts only.
  - Mark `pm.1`–`pm.5` `[x]` only when their artifacts exist and are
    verifiable. If a step does not apply (for example `pm.4` with no
    operator-controlled spoof origin), leave it `[ ]` and add `N/A: <reason>`.
  - Redact tokens and canary markers beyond the token prefix; report the
    handler path, the check, and the sink — not the payload.
  - Stop. Do not start another phase.
  - artifact: `workspace/<target>/reports/xss-postmessage-summary.md`
  - log: `workspace/<target>/logs/04f-xss-postmessage.log`

Final checks:

```bash
/usr/bin/find "$BASE/analyzed/xss-postmessage" -type f -size 0 -print
/usr/bin/wc -l "$BASE/analyzed/xss-postmessage/"*.tsv
/usr/bin/grep -c '^' "$BASE/logs/04f-xss-postmessage.log"
/usr/bin/stat -c '%a %n' "$BASE/analyzed/xss-postmessage/"*.tsv
```

## Checklist append block

Run once in `pm.1`. It appends the same items used above, so the reviewer can
verify paths.

```bash
BASE="workspace/app.example.com"
[ -f "$BASE/checklist.md" ] || : > "$BASE/checklist.md"

if ! /usr/bin/grep -q '`pm.1`' "$BASE/checklist.md"; then
  /usr/bin/printf '%s\n' \
    '' '## postMessage XSS — cross-origin messaging' \
    '- [ ] `pm.1` Initialize workspace, confirm authorization, load prior evidence' \
    '  - artifact: `workspace/<target>/analyzed/xss-postmessage/scope.md`' \
    '  - log: `workspace/<target>/logs/04f-xss-postmessage.log`' \
    '- [ ] `pm.2` Audit every `message` handler: origin check, sink, data flow' \
    '  - artifact: `workspace/<target>/analyzed/xss-postmessage/handlers.tsv`' \
    '  - log: `workspace/<target>/logs/04f-xss-postmessage.log`' \
    '- [ ] `pm.3` Send canary messages from a controlled sender origin, record sink reach' \
    '  - artifact: `workspace/<target>/analyzed/xss-postmessage/canary-results.tsv`' \
    '  - log: `workspace/<target>/logs/04f-xss-postmessage.log`' \
    '- [ ] `pm.4` Test origin-spoof variants against weak checks, from operator-controlled origins only' \
    '  - artifact: `workspace/<target>/analyzed/xss-postmessage/spoof-results.tsv`' \
    '  - log: `workspace/<target>/logs/04f-xss-postmessage.log`' \
    '- [ ] `pm.5` Clean replay, apply the kill-list, verify artifacts, write the summary' \
    '  - artifact: `workspace/<target>/reports/xss-postmessage-summary.md`' \
    '  - log: `workspace/<target>/logs/04f-xss-postmessage.log`' \
    >> "$BASE/checklist.md"
fi
```

## Reporting

`reports/xss-postmessage-summary.md` must be reproducible from local artifacts:

```markdown
# postMessage XSS Summary — <target>

- Program: <program name>, scope entry `<host>`
- Authorization: <policy clause or report reference>
- Result: confirmed | not confirmed | partially verified
- Primary technique: <step id, e.g. pm.3 canary / pm.4 spoof>

## Confirmed

| # | Handler | Check (verbatim) | Sink | Sender origin | Observed marker | Echo-back | Confidence |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `app.js:412` | `event.origin.includes('trusted.example')` | `innerHTML` | `<operator-controlled origin>` | title-change | echo-back | high |

## Gate 0 (verify step)

- Attacker can do: <concrete action the execution represents, e.g. script in the target origin acting in the visitor's session>
- Victim loses: <session control / data / money / trust, or what an unauthenticated visitor's browser exposes>
- Reproducible in 10 minutes: <yes, with the sender-page + target-page + canary steps / no, with reason>

## Candidates (not confirmed)

- ...

## Kill-list (N/A with reason)

| Handler | Reason |
| --- | --- |
| `widget.js:88` | strict `===` origin check against the exact expected origin |
| `chat.js:203` | sink HTML-encodes before use |
| `embed.js:51` | CSP `script-src` blocked inline-handler execution |

## Data handling

- Customer data accessed: none
- Redactions applied: canary tokens (prefix only), cookies, tokens

## Limitations

- Out-of-scope hosts skipped: ...
- Rate limits, CAPTCHAs, or lockouts encountered: ...
- Origin-spoof variants not run: <reason, e.g. no operator-controlled spoof origin available>
- Handlers reachable only from a trusted vendor origin the operator does not control: ...
```

Do not include cookies, bearer tokens, canary token values beyond the prefix,
or message bodies. State severity only where the evidence supports it;
"canary executed and passed clean replay" is stronger than "handler has no
origin check". Submit through the program's channel and keep the local
evidence directory private.

## Failure handling

- Authorization or scope unclear: stop before `pm.3`, leave items unchecked.
- Policy forbids active client-side testing: run `pm.2` only, record the policy
  clause, and mark `pm.3`–`pm.4` N/A.
- Missing Phase 02 inputs: record it, grep whatever JS is present, and mark
  the gap in the report rather than inventing handlers.
- No postMessage handlers found: stop after `pm.2`, mark `pm.3`–`pm.4` N/A
  with reason, leave items `[ ]`, still write the summary.
- Target page unreachable, or framing/popup both blocked: record the control,
  mark the affected step N/A with reason, still write the summary.
- Rate limiting, lockout, or CAPTCHA: stop immediately, record the control as
  present, and do not attempt to defeat it.
- No operator-controlled spoof origin: skip `pm.4`, record the bypass as
  theoretical, never report it as confirmed.
- Candidate failing clean replay: demote to N/A, never report it.
- Candidate failing Gate 0 (no concrete attacker action, no real victim loss,
  or not reproducible in 10 minutes): demote to N/A, never report it.
- Playwright missing: `pm_probe.py` exits 127 with `verdict=skipped
  reason=playwright-not-installed` and an install hint — a skip, not a
  failure. Run `pm.2` only, leave `pm.3` unchecked with reason
  `playwright not installed`, and do not fabricate results. Never install
  silently.
- CSP blocks the canary at the sink: kill-list the handler (CSP-blocked
  injection), do not escalate the payload to defeat the CSP.
- Any non-zero script exit: keep the item unchecked, log the reason, and do
  not fabricate artifacts.

## Limitations

- A canary proves execution in the operator's own session, not exploitation of
  a real user. The report must say so.
- Handlers reachable only from a trusted vendor origin the operator does not
  control cannot be confirmed end to end; the static audit plus the weak-check
  classification is the evidence.
- If the target page requires an authenticated session the operator does not
  have, `pm.3` cannot run; use a session from `03-login-process` only when the
  program permits it, and note the gap otherwise.
- `iframe` embedding may be blocked by `X-Frame-Options` / CSP
  `frame-ancestors`; the popup fallback needs popups allowed in the operator's
  browser session.
- `javascript:` URL canaries only fire where the sink assigns to a URL slot
  that executes script; a `location` assignment that merely navigates is not
  XSS.
- Findings are only as good as the observed marker. A message that reaches a
  sink but produces no marker (for example it lands in `textContent`) is not
  execution.
```

## Out of scope

- Payout tiers, Burp / DOM Invader, or any tool dependency beyond Playwright
  + Chromium and Python 3 standard library.
- Cookie, `localStorage`, or token exfiltration; external collectors;
  keylogging; writing to another user's data.
- Backdoor-admin creation, social-engineering a real admin, IMDS chaining,
  CI/CD / Kubernetes / Jupyter hunting.
- Reflected, stored, DOM, mXSS, and sanitizer-bypass XSS (sibling `04*`
  skills); sender-side `postMessage(data, '*')` leakage as a finding.
