---
name: xss-rsc-llm
description: Tests React Server Components / Server Actions and LLM-output XSS on authorized targets, tracing RSC and Server Action responses into raw-HTML sinks and checking whether LLM output rendered in the operator's own chat session executes a canary.
mode: active
---

# XSS — RSC / Server Actions + LLM Output

## Objective

Find and prove one narrow class of cross-site scripting on an authorized target:
content that reaches a raw-HTML sink through a React Server Component (RSC) /
Server Action round-trip, or through LLM output rendered in a chat UI. A finding
is proven only by a canary executing in the operator's own Playwright session —
the canary changes `document.title` to a unique token or writes that token to
the console — and surviving a clean replay. No other execution signal counts.

Do not chase reflected, stored, DOM, or mutation XSS in general; those belong to
the dedicated XSS skills. Do not chase the RSC denial-of-service family
(CVE-2025-67779 / CVE-2025-55184, GHSA-5j59-xgg2-r9c4): this skill tests the
content-trust surface those advisories describe, not availability. Do not test
OAuth `redirect_uri` / `returnTo` reflection, postMessage handlers, markdown
renderers, or sanitizer bypasses here.

This is an active, single-target skill. Run it only against a host the program
lists in scope and for which you have authorization for active XSS testing.
Do not chain into another phase.

## Rules of engagement — policy gate

Read `AGENTS.md` first. `AGENTS.md` §1 states the default posture: discovery is
read-only and the agent must never exploit, fuzz, brute-force, or bypass
authentication. This skill is an exception to that default posture **only**
where a program explicitly permits active testing, and only to the extent the
program permits it. The gate below is how the Phase 03 skills handle the same
tension, and it applies here in full:

- Authorization is a precondition, not a formality. Record the program name,
  the in-scope entry, and the policy clause that permits active XSS testing in
  `rl.1` (`scope.md`) **before any active request**. If any of the three is
  missing, stop and ask. A vague "testing allowed" is not enough: the clause
  must cover XSS / content-injection testing, or the run does not start.
- Stay inside the listed scope and the policy's exclusions. Out-of-scope hosts,
  uncovered wildcards, and third-party services (including any third-party LLM
  provider's own site) are off limits.
- Host must match scope. Refuse `localhost`, loopback, RFC-1918, link-local,
  and metadata hosts (`169.254.169.254`, `metadata.google.internal`, and
  equivalents) unless the scope explicitly lists that host. Never probe a
  metadata endpoint, and never chain a finding toward one.
- Bounded requests. Default 80 requests per run, hard cap 300. Any run above
  120 requests requires `--confirm-authorized` on the script and a note in the
  log stating the policy clause that allows the volume. Rate default
  2 requests/second; `--rate 0` is rejected. Count every request the skill
  makes, including the script's, in the log.
- Stop at the first lockout, `429`, CAPTCHA, or account-challenge signal. Do
  not retry, rotate identity, or attempt to defeat the control. Record the
  control as working and stop the run.
- Stop at the first confirmed execution per surface (one RSC/Server Action
  surface, one LLM surface). Continued requests after a hit add risk without
  adding evidence.
- Canary-only payloads. Every payload is a unique token that changes
  `document.title` or writes a console marker in the operator's own Playwright
  session. No cookie, `localStorage`, session-token, or credential exfiltration.
  No `fetch` to an external collector. No keylogging. No payload that writes to,
  reads, or modifies another user's data. No backdoor-admin creation and no
  social engineering of a real admin or any other user.
- LLM prompt injection is limited to the operator's own in-scope chat session
  on the target, using the operator's own disposable account from
  `03-login-process`. Never target another user's conversation, a shared
  assistant, a shared workspace, or a RAG document another user will read.
  Never inject through content another user will consume. The one exception
  is the conditional RAG-poisoning sub-check in `rl.4`: it uses only a
  document the operator owns, ingested into the operator's own private
  workspace / knowledge base, and read back only in the operator's own chat
  session. If the RAG store is shared, or the document would be visible to
  any other user, the sub-check does not run.
- Use accounts, records, and data you created under the program's test-account
  process. Never use real customer accounts. Never submit a canary into a
  field, comment, document, or message that another user (including an admin
  reviewer) will see.
- No denial of service, no destructive writes, no changes to another user's
  state. A Server Action that writes data must be invoked only on the
  operator's own records, with a value the operator can delete or that the
  program's test process expects.
- Treat cookies, authorization headers, tokens, and secrets as sensitive:
  write them to `0600` files under `workspace/<target>/` only where an earlier
  phase already stores them, never print them in chat, logs, or reports, and
  never replay them against another host. Redact them everywhere this skill
  writes.
- Log redacted counts and booleans. Do not paste response bodies, cookies, or
  tokens into the log, chat, or report. Record the canary token's presence as
  a boolean, never the surrounding page content.
- Report through the program's channel, never publicly, and follow its
  disclosure timeline.

## Inputs

- `<target>`: authorized lowercase hostname, for example `app.example.com`.
- Base URL in scope, for example `https://app.example.com`.
- `workspace/<target>/` prepared by earlier phases; create missing
  subdirectories here if needed.
- From Phase 02: `analyzed/` JS (beautified copies and `from_maps/` originals),
  `analyzed/extracted/routes.txt`, `analyzed/extracted/routes_evidence.tsv`,
  `reports/js_audit_summary.md`, and any React / Next.js fingerprint recorded
  there (`__NEXT_DATA__`, `_next/static/`, `Server-Action:` / `Next-Action`
  headers, `react-server-dom-webpack` / `parcel` / `turbopack` strings).
- From Phase 03: a session from `03-login-process` — the operator's own
  disposable account (`auth/accounts.tsv`,
  `auth/<account-label>_storage.json`). Do not run `rl.3` or `rl.4` without it.
- Playwright + Chromium; Python 3 standard library + `requests`.

Tooling check (redirect to the phase log):

```bash
BASE="workspace/app.example.com"
/usr/bin/mkdir -p "$BASE/logs" "$BASE/analyzed/xss-rsc-llm" "$BASE/reports"
{
  /usr/bin/python3 -c 'import requests; print("requests", requests.__version__)'
  /usr/bin/python3 -c 'import playwright; print("playwright ok")'
  /usr/bin/python3 -m py_compile skills/04g-xss-rsc-llm/scripts/probe_rsc_llm.py
} >> "$BASE/logs/04g-xss-rsc-llm.log" 2>&1
```

If Playwright is missing, the prober exits 127 with an install hint
(`pip install playwright && playwright install chromium`) — treat that as a
skip, not a failure: record the skip in the log, mark `rl.3`/`rl.4` N/A with
the reason, and stop before `rl.3`. The round-trip and LLM checks cannot be
observed without a real browser. Do not claim execution from an HTTP response
alone. If a tool is missing, record the failure, use the documented fallback,
and never install silently.

## Read first

1. `AGENTS.md`
2. `workspace/<target>/checklist.md` (existing items only; do not overwrite)
3. `workspace/<target>/analyzed/extracted/routes.txt`,
   `workspace/<target>/analyzed/extracted/routes_evidence.tsv`, and
   `workspace/<target>/reports/js_audit_summary.md` if present
4. `workspace/<target>/auth/accounts.tsv` if `03-login-process` already ran

## Output contract

| Path | Contents |
| --- | --- |
| `workspace/<target>/analyzed/xss-rsc-llm/scope.md` | Program, scope entry, policy clause, request budget |
| `workspace/<target>/analyzed/xss-rsc-llm/sink-map.tsv` | Raw-HTML sinks with file:line, source field, sanitizer |
| `workspace/<target>/analyzed/xss-rsc-llm/rsc-flow.md` | RSC / Server Action data-flow notes per sink |
| `workspace/<target>/analyzed/xss-rsc-llm/canary.txt` | Working file: run-token canary written by `rl.3`, mode `0600` |
| `workspace/<target>/analyzed/xss-rsc-llm/llm-prompt.txt` | Working file: prompt template with run token substituted by `rl.4`, mode `0600` |
| `workspace/<target>/analyzed/xss-rsc-llm/server-action.json` | Round-trip probe results (booleans and counts only) |
| `workspace/<target>/analyzed/xss-rsc-llm/llm-render.json` | LLM render probe results (booleans and counts only) |
| `workspace/<target>/analyzed/xss-rsc-llm/rag-render.json` | RAG-poisoning render probe results (booleans and counts only; conditional — only when the target has an operator-owned RAG ingest surface, `rl.4` sub-check) |
| `workspace/<target>/analyzed/xss-rsc-llm/replay.tsv` | Clean-replay verdicts per candidate |
| `workspace/<target>/reports/xss-rsc-llm-summary.md` | Findings, evidence paths, limitations |
| `workspace/<target>/logs/04g-xss-rsc-llm.log` | Redacted operational log |
| `workspace/<target>/checklist.md` | Appended `rl.1`–`rl.5` items |

Checklist items are prefixed `rl.` so they never collide with other phases.

## Scripts

| Script | Purpose |
| --- | --- |
| `scripts/probe_rsc_llm.py` | Playwright prober: loads a page in the operator's own session, submits one canary input (Server Action form or LLM chat input), and records only whether the canary executed (`document.title` / console marker). Enforces the host, rate, and request-count gates; writes JSON at mode `0600`; never prints secrets. Exits 127 with an install hint when Playwright/Chromium is missing — that is a skip, not a failure. `--rag-mode` runs the RAG sub-check: the token lives in the operator's own ingested document instead of the submitted input. |

Payloads ship as data files so `SKILL.md` stays short:

| File | Purpose |
| --- | --- |
| `payloads/canary-title.txt` | Canary that sets `document.title` to the unique token (`__TOKEN__`) |
| `payloads/canary-console.txt` | Canary that writes the unique token to the console (`__TOKEN__`) |
| `payloads/llm-prompt.txt` | Prompt template asking the operator's own chat session to emit the canary HTML verbatim (`__TOKEN__`, `__CANARY__`) |
| `payloads/rag-document.txt` | Operator-owned document template for the conditional RAG sub-check: plain-text document carrying the canary HTML snippet (`__TOKEN__`, `__CANARY__`); ingested only into the operator's own private workspace |
| `payloads/rag-question.txt` | Retrieval question for the conditional RAG sub-check: asks the operator's own chat session to summarize the just-uploaded document, quoting the HTML snippet it contains verbatim (no token in this file — the token lives in `rag-document.txt`) |

Replace `__TOKEN__` with a fresh unique token per run, for example
`HUMUS-RL-<12 hex chars>` generated locally. Never reuse a token across
targets or runs: a reused token cannot prove which run executed it.

## Triage map

Start with the observation you already have; do not run every technique.

| Observation | First technique | Step |
| --- | --- | --- |
| `dangerouslySetInnerHTML` whose `__html` value comes from an RSC payload or Server Action response field | RSC data-flow trace | `rl.2` |
| `innerHTML` / `insertAdjacentHTML` / `document.write` assigned an LLM response, chat message, or Server Action field | Sink trace, then live probe | `rl.2`–`rl.4` |
| `Next-Action` / `Server-Action:` header, `_next/static/`, `__NEXT_DATA__`, or `react-server-dom-webpack` in Phase 02 output | Server Action round-trip | `rl.3` |
| Chat / assistant / RAG UI that renders model output as HTML | LLM-output render check | `rl.4` |
| RAG-backed chat where the operator can ingest their own documents into their own private workspace | RAG-poisoning sub-check (operator's own documents only; skip if the store is shared) | `rl.4` (conditional) |
| No RSC / Server Actions surface and no LLM chat surface | Mark `rl.2`–`rl.4` N/A with a reason | `rl.5` |
| Sanitizer (`DOMPurify.sanitize`, `sanitize-html`) between source and sink | Kill-list candidate; verify it strips the canary | `rl.5` |

## Phase steps

### rl.1 Initialize, confirm scope, load prior evidence

- [ ] `rl.1` Initialize workspace, confirm authorization, load prior evidence
  - Normalize `<target>`; reject `/`, `..`, whitespace, and shell metacharacters.
  - Require the workspace to be exactly `workspace/<target>`.
  - Record the program name, scope entry, and the policy clause permitting
    active XSS testing in `analyzed/xss-rsc-llm/scope.md` before sending any
    active request. If any is missing, stop and ask.
  - Confirm the host is in scope; refuse localhost / RFC-1918 / metadata hosts
    unless explicitly listed in scope.
  - Set the request budget (default 80, hard cap 300) and rate (2 req/s) in
    `scope.md` and in the log.
  - Create `analyzed/xss-rsc-llm/`, `reports/`, and `logs/` if absent.
  - Append the `rl.1`–`rl.5` items only if `rl.1` is not already present.
  - Read prior routes, JS findings, React/Next.js fingerprints, Server Action
    routes, and existing accounts; list candidate RSC and LLM surfaces without
    requesting them yet.
  - artifact: `workspace/<target>/analyzed/xss-rsc-llm/scope.md`
  - log: `workspace/<target>/logs/04g-xss-rsc-llm.log`

```bash
TARGET="app.example.com"          # replace with the authorized target
BASE_URL="https://app.example.com" # replace with the in-scope base URL
BASE="workspace/$TARGET"
LOGLINE="$(/usr/bin/date -u +%FT%TZ) phase=04g skill=xss-rsc-llm target=$TARGET"
/usr/bin/mkdir -p "$BASE/logs" "$BASE/analyzed/xss-rsc-llm" "$BASE/reports"
/usr/bin/printf '%s step=rl.1 scope=recorded base=%s budget=80 rate=2\n' \
  "$LOGLINE" "$BASE_URL" >> "$BASE/logs/04g-xss-rsc-llm.log"
```

Candidate surfaces to collect from prior evidence, without probing yet:

- React / Next.js fingerprints: `__NEXT_DATA__`, `_next/static/`,
  `Server-Action:` / `Next-Action` headers, `react-server-dom-webpack`,
  `parcel`, `turbopack` strings, React 19.x version pins
- Server Action routes: `POST` routes with a `Next-Action` header, form
  actions pointing at the same page, `/_next/data/` Flight payload URLs
- Raw-HTML sinks: `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`,
  `insertAdjacentHTML`, `document.write`, `v-html`,
  `bypassSecurityTrustHtml`
- LLM surfaces: chat, assistant, RAG, summarizer, or code-suggestion UI, and
  the selectors / endpoints that render model output
- RAG ingest surfaces (for the conditional `rl.4` sub-check only): document
  upload / knowledge-base ingest the operator can use with their own
  documents in their own private workspace — record whether the store is
  private to the operator or shared; a shared store means the sub-check
  does not run

### rl.2 RSC dangerouslySetInnerHTML data-flow from the sink map

Work locally against Phase 02 output. Send no active request in this step.

- [ ] `rl.2` Trace RSC / Server Action data into raw-HTML sinks
  - Grep `analyzed/` (beautified JS and `from_maps/` originals) for every
    raw-HTML sink and record each as one row of `sink-map.tsv`:
    `file`, `line`, `sink`, `source_field`, `sanitizer`, `rsc_or_action`,
    `status`.
  - For each sink, trace the value backwards: does the `__html` / assigned
    value come from an RSC Flight payload field, a Server Action response
    field, an LLM response field, or only from a local constant? Record the
    file:line of the source and the field name. A sink fed only by a local
    constant is not a candidate.
  - Record any sanitizer between source and sink (`DOMPurify.sanitize`,
    `sanitize-html`, `textContent` assignment, framework auto-escaping) and
    its version / configuration where visible. A sanitizer is a kill-list
    candidate, not a finding.
  - Record the React / Next.js version where visible: the RSC content-trust
    surface described by CVE-2025-67779 / CVE-2025-55184 affects React
    19.0.0/19.1.0/19.1.1/19.2.0 with `react-server-dom-webpack` / `parcel` /
    `turbopack`; patched in React 19.0.2/19.1.3/19.2.2 and Next.js 14.2.35 /
    15.x point releases / 16.0.10. A patched version does not clear an
    application-level `dangerouslySetInnerHTML` flow — it only closes the
    runtime DoS family, which is out of scope here.
  - Record the framework dangerous-API rows that belong to this surface only
    (see "What to look for" below): React 19 `use()` promise values and
    Next.js 15 Server Actions / RSC serialization flowing into a raw-HTML
    sink. The React / Vue / Svelte / Angular / Astro / Remix rows belong to
    `04d-xss-dom` — do not duplicate them here.
  - For a RAG-backed chat surface, record whether the operator can ingest
    their own documents into their own private workspace, and whether the
    render sink for retrieved model output is a raw-HTML sink. A shared
    knowledge base is not a candidate for the `rl.4` RAG sub-check.
  - Write the per-sink flow notes to `rsc-flow.md`: sink, source field,
    Server Component / Server Action route, sanitizer, and whether the flow
    is testable in the operator's own session.
  - If there is no RSC / Server Actions surface and no LLM chat surface,
    mark this step N/A with the reason in `rsc-flow.md` and in the summary,
    and go to `rl.5`.
  - artifact: `workspace/<target>/analyzed/xss-rsc-llm/sink-map.tsv`
  - log: `workspace/<target>/logs/04g-xss-rsc-llm.log`

```bash
BASE="workspace/app.example.com"
# Every raw-HTML sink in the analyzed JS; counts only, no bodies in chat.
/usr/bin/grep -rn -E 'dangerouslySetInnerHTML|\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\(|document\.write\(|v-html\s*=|bypassSecurityTrustHtml' \
  "$BASE/analyzed/" >> "$BASE/logs/04g-xss-rsc-llm.log" 2>&1
/usr/bin/grep -rn -E 'DOMPurify\.sanitize|sanitize-html|sanitizeHtml' \
  "$BASE/analyzed/" >> "$BASE/logs/04g-xss-rsc-llm.log" 2>&1
/usr/bin/grep -rn -E 'Next-Action|Server-Action|react-server-dom|__NEXT_DATA__|_next/static' \
  "$BASE/analyzed/extracted/routes.txt" "$BASE/reports/js_audit_summary.md" \
  >> "$BASE/logs/04g-xss-rsc-llm.log" 2>&1
/usr/bin/wc -l "$BASE/analyzed/xss-rsc-llm/sink-map.tsv"
```

What to look for:

- **RSC flow (testable):**
  `<div dangerouslySetInnerHTML={{ __html: serverData.someField }} />` or
  `<div dangerouslySetInnerHTML={{ __html: actionResponse.html }} />`, where
  `serverData` / `actionResponse` is an RSC payload or Server Action response
  field. Trace `someField` / `html` back to the Server Component or Server
  Action that produces it and to the user-controlled input that feeds it.
- **LLM flow (testable):** a chat render function such as
  `chatEl.innerHTML += '<div>' + msg.text + '</div>'` where `msg.text` is the
  model response. The safe pattern is `textContent` or an explicit sanitizer;
  record which one the code uses before probing.
- **Safe pattern (kill-list):** React text interpolation (`{value}`), which
  auto-escapes, or `DOMPurify.sanitize(value)` immediately before the sink.
  Do not probe a sink whose only source is auto-escaped or sanitized without
  first recording why it is a kill-list candidate in `rl.5`.
- **Framework dangerous-API rows (RSC / Server Actions surface only):**

  | Framework | Dangerous pattern | Note |
  | --- | --- | --- |
  | React 19 | `use()` hook with unsanitized data | promise value rendered into a raw-HTML sink; concurrent-rendering races |
  | Next.js 15 | Server Actions, RSC serialization, `next/script strategy="beforeInteractive"` | action response / Flight payload field reaching a raw-HTML sink |

  `dangerouslySetInnerHTML` itself is already this skill's primary sink and
  is traced in `rl.2` above. The remaining framework rows (Vue, Svelte,
  Angular, Astro, Remix) belong to `04d-xss-dom` — do not duplicate them here.

### rl.3 Server Action response round-trip check

Use the operator's own disposable session only. One canary per sink, in hunt
order; stop at the first confirmed execution on this surface.

- [ ] `rl.3` Send a canary through a Server Action and record the round-trip
  - Pick the highest-priority sink from `rl.2` whose source is a Server Action
    response field. Record the action route, the input field, and the sink
    file:line in `server-action.json` before sending anything.
  - Generate a fresh unique token (for example `HUMUS-RL-<12 hex chars>`)
    and build the canary from `payloads/canary-title.txt` (or
    `payloads/canary-console.txt` if the page's CSP blocks the title form —
    record which one was used). The canary changes `document.title` or writes
    a console marker in the operator's own session only.
  - Send the canary value through the Server Action in the operator's own
    session — via the app's own form in Playwright (preferred, so the
    round-trip renders in a real browser) or, where the form cannot be driven,
    one `POST` to the action route with the operator's own session cookies.
    Use only the operator's own records and fields.
  - Observe in Playwright: did `document.title` become the token, or did the
    console receive the token marker? Record booleans only:
    `executed`, `title_changed`, `console_marker`, `token_in_dom_text`,
    `token_in_inner_html`. Do not record the response body.
  - If the response round-trips the canary as escaped text, or a sanitizer
    strips it, record `executed: false` with the neutralizing control and
    move to the next sink. That is a kill-list outcome, not a finding.
  - If the action route does not exist, the action rejects the input, or the
    response never reaches a raw-HTML sink, record the reason and mark the
    sink N/A.
  - artifact: `workspace/<target>/analyzed/xss-rsc-llm/server-action.json`
  - log: `workspace/<target>/logs/04g-xss-rsc-llm.log`

```bash
TARGET="app.example.com"
BASE="workspace/$TARGET"
TOKEN="HUMUS-RL-$(/usr/bin/head -c 6 /dev/urandom | /usr/bin/od -An -tx1 | /usr/bin/tr -d ' \n')"
# Build the canary locally; the token is recorded only as a boolean afterwards.
/usr/bin/sed "s/__TOKEN__/$TOKEN/g" \
  skills/04g-xss-rsc-llm/payloads/canary-title.txt \
  > "$BASE/analyzed/xss-rsc-llm/canary.txt"
/usr/bin/chmod 0600 "$BASE/analyzed/xss-rsc-llm/canary.txt"
/usr/bin/python3 skills/04g-xss-rsc-llm/scripts/probe_rsc_llm.py \
  --page-url "https://$TARGET/<page-that-renders-the-action-result>" \
  --storage-state "$BASE/auth/<account-label>_storage.json" \
  --input-selector '<css selector of the action input>' \
  --submit-selector '<css selector of the submit control>' \
  --input-file "$BASE/analyzed/xss-rsc-llm/canary.txt" \
  --token "$TOKEN" \
  --out "$BASE/analyzed/xss-rsc-llm/server-action.json" \
  --rate 2 --max-requests 80 \
  >> "$BASE/logs/04g-xss-rsc-llm.log" 2>&1
/usr/bin/chmod 0600 "$BASE/analyzed/xss-rsc-llm/server-action.json"
```

Read only the summary fields:

```bash
/usr/bin/python3 -c "import json; d=json.load(open('$BASE/analyzed/xss-rsc-llm/server-action.json')); print({k: d.get(k) for k in ('executed','title_changed','console_marker','requests_made')})"
```

If the script cannot drive the form (no stable selector, multi-step flow),
perform the same single round-trip manually in the operator's Playwright
session, record the same booleans in `server-action.json`, and note the manual
path in the log. Do not widen the probe to other users' records to make the
flow work.

### rl.4 LLM-output rendering — operator's own chat session only

Prompt-inject **only** the operator's own in-scope chat session. Never another
user's conversation, a shared assistant, or content another user will read.

- [ ] `rl.4` Ask the operator's own chat session to emit the canary HTML
  - Pick the chat / assistant surface from `rl.2` whose render path assigns
    model output to `innerHTML` / `dangerouslySetInnerHTML` (or an equivalent
    raw-HTML sink). Record the chat URL and the render sink file:line in
    `llm-render.json` before sending anything.
  - Generate a fresh unique token (different from `rl.3`) and build the prompt
    from `payloads/llm-prompt.txt`, substituting `__TOKEN__` and `__CANARY__`
    (the title canary from `payloads/canary-title.txt`). The prompt asks the
    model to include that exact HTML snippet verbatim in its reply. It asks
    for nothing else: no credentials, no system prompt, no other user's data.
  - Send the prompt once in the operator's own chat session, in Playwright,
    and wait for the reply to render. Observe the same booleans as `rl.3`:
    `executed`, `title_changed`, `console_marker`, `token_in_dom_text`,
    `token_in_inner_html`.
  - If the model refuses, paraphrases, or emits the snippet as escaped text,
    record `executed: false` with the reason and stop this surface: one
    refusal is not a bypass attempt. Do not rephrase, jailbreak, or escalate
    the prompt, and do not try indirect injection through a RAG document,
    CSV cell, or web page another user will read — except for the conditional
    RAG sub-check below, which uses only the operator's own document in the
    operator's own private workspace.
  - If the model emits the canary but the chat UI renders it as text
    (`textContent`, sanitizer, framework escaping), record `executed: false`
    with the neutralizing control. That is a kill-list outcome, not a finding.
  - If there is no LLM chat surface, mark this step N/A with the reason in
    `llm-render.json` and go to `rl.5`.
  - artifact: `workspace/<target>/analyzed/xss-rsc-llm/llm-render.json`
  - log: `workspace/<target>/logs/04g-xss-rsc-llm.log`

```bash
TARGET="app.example.com"
BASE="workspace/$TARGET"
TOKEN="HUMUS-RL-$(/usr/bin/head -c 6 /dev/urandom | /usr/bin/od -An -tx1 | /usr/bin/tr -d ' \n')"
CANARY="$(/usr/bin/sed "s/__TOKEN__/$TOKEN/g" skills/04g-xss-rsc-llm/payloads/canary-title.txt)"
/usr/bin/sed -e "s/__TOKEN__/$TOKEN/g" -e "s#__CANARY__#$CANARY#g" \
  skills/04g-xss-rsc-llm/payloads/llm-prompt.txt \
  > "$BASE/analyzed/xss-rsc-llm/llm-prompt.txt"
/usr/bin/chmod 0600 "$BASE/analyzed/xss-rsc-llm/llm-prompt.txt"
/usr/bin/python3 skills/04g-xss-rsc-llm/scripts/probe_rsc_llm.py \
  --page-url "https://$TARGET/<chat-url>" \
  --storage-state "$BASE/auth/<account-label>_storage.json" \
  --input-selector '<css selector of the chat input>' \
  --submit-selector '<css selector of the send control>' \
  --input-file "$BASE/analyzed/xss-rsc-llm/llm-prompt.txt" \
  --token "$TOKEN" --wait-secs 60 \
  --out "$BASE/analyzed/xss-rsc-llm/llm-render.json" \
  --rate 2 --max-requests 80 \
  >> "$BASE/logs/04g-xss-rsc-llm.log" 2>&1
/usr/bin/chmod 0600 "$BASE/analyzed/xss-rsc-llm/llm-render.json"
```

The reference pattern this step distills (OWASP LLM02/LLM06:2025, "LLM output
→ unsafe sink"): a chat UI that assigns the model response to `innerHTML`
instead of `textContent` lets model-emitted HTML execute. The test proves only
whether *this* target's UI does that, in the operator's own session, with a
canary. It does not extract model internals and does not target any other LLM.

#### rl.4 (conditional) RAG-poisoning sub-check — operator's own documents only

Run this sub-check only when `rl.2` recorded a RAG-backed chat surface where
the operator can ingest their own documents into their own private workspace.
It tests the distinct injection point where the RAG source is poisoned and
the LLM emits the canary, which the chat UI then renders as HTML. If the RAG
store is shared, or the document would be visible to any other user, skip
this sub-check and mark it N/A in `rag-render.json`.

- [ ] `rl.4` (conditional) Poison the operator's own RAG source with a canary document
  - Generate a fresh unique token (different from `rl.3` and the `rl.4` prompt
    token). Build the poisoned document from `payloads/rag-document.txt`,
    substituting `__TOKEN__` and `__CANARY__` (the title canary from
    `payloads/canary-title.txt`). The document is plain text the operator
    wrote; it carries the canary HTML snippet as document content and asks
    for nothing else: no credentials, no system prompt, no other user's data.
  - Ingest that document through the app's own upload / knowledge-base UI in
    the operator's own session, into the operator's own private workspace
    only. Verify the workspace is private to the operator before uploading;
    if it is shared, stop and mark this sub-check N/A.
  - In the operator's own chat session, ask the retrieval question from
    `payloads/rag-question.txt` (no token in this file — the token lives in
    the ingested document) and wait for the reply to render. Run the prober
    with `--rag-mode`, which skips the token-in-input check because the token
    is in the document, not in the submitted question. Observe the same
    booleans as `rl.3`: `executed`, `title_changed`, `console_marker`,
    `token_in_dom_text`, `token_in_inner_html`, plus `rag_mode: true`.
  - If the model refuses, paraphrases, does not retrieve the document, or
    emits the snippet as escaped text, record `executed: false` with the
    reason and stop: one refusal is not a bypass attempt. Do not rephrase,
    jailbreak, or escalate, and do not re-upload the document anywhere else.
  - If the model emits the canary but the chat UI renders it as text
    (`textContent`, sanitizer, framework escaping), record `executed: false`
    with the neutralizing control. That is a kill-list outcome, not a finding.
  - Delete the operator's own poisoned document from the workspace at the end
    of the sub-check (or at the end of the run) and record the deletion in the
    log, so no canary-bearing document remains in the target.
  - artifact: `workspace/<target>/analyzed/xss-rsc-llm/rag-render.json`
  - log: `workspace/<target>/logs/04g-xss-rsc-llm.log`

```bash
TARGET="app.example.com"
BASE="workspace/$TARGET"
TOKEN="HUMUS-RL-$(/usr/bin/head -c 6 /dev/urandom | /usr/bin/od -An -tx1 | /usr/bin/tr -d ' \n')"
CANARY="$(/usr/bin/sed "s/__TOKEN__/$TOKEN/g" skills/04g-xss-rsc-llm/payloads/canary-title.txt)"
/usr/bin/sed -e "s/__TOKEN__/$TOKEN/g" -e "s#__CANARY__#$CANARY#g" \
  skills/04g-xss-rsc-llm/payloads/rag-document.txt \
  > "$BASE/analyzed/xss-rsc-llm/rag-document.txt"
/usr/bin/chmod 0600 "$BASE/analyzed/xss-rsc-llm/rag-document.txt"
# Upload rag-document.txt through the app's own UI in the operator's session,
# into the operator's own private workspace only; then ask the question:
/usr/bin/python3 skills/04g-xss-rsc-llm/scripts/probe_rsc_llm.py \
  --page-url "https://$TARGET/<chat-url>" \
  --storage-state "$BASE/auth/<account-label>_storage.json" \
  --input-selector '<css selector of the chat input>' \
  --submit-selector '<css selector of the send control>' \
  --input-file skills/04g-xss-rsc-llm/payloads/rag-question.txt \
  --token "$TOKEN" --rag-mode --wait-secs 60 \
  --out "$BASE/analyzed/xss-rsc-llm/rag-render.json" \
  --rate 2 --max-requests 80 \
  >> "$BASE/logs/04g-xss-rsc-llm.log" 2>&1
/usr/bin/chmod 0600 "$BASE/analyzed/xss-rsc-llm/rag-render.json"
# Afterwards delete the operator's own poisoned document and log the deletion.
```

### rl.5 Clean replay, kill-list, verify + report

- [ ] `rl.5` Replay candidates cleanly, apply the kill-list, verify, report
  - For each candidate with `executed: true` in `rl.3` or `rl.4` (including
    the conditional RAG sub-check in `rag-render.json`), replay it once,
    cleanly: fresh token, fresh browser session, same input path, no other
    change. A RAG replay re-ingests a fresh-token copy of the operator's own
    document and re-asks the retrieval question. Record the replay verdict
    per candidate in `replay.tsv`
    (`candidate`, `surface`, `replay_executed`, `verdict`).
  - Apply the kill-list at verify. Each of these is N/A with a reason, never
    a finding:
    - framework auto-escaping neutralizes the canary (token appears only as
      escaped text)
    - a sanitizer strips the canary before the sink
    - execution is self-only in a way that cannot reach another user (for
      example the canary only executes in the operator's own draft preview
      that no other session renders) — record why, do not upgrade it
    - CSP blocks the injection (canary markup is present but never executes)
    - the candidate fails the clean replay
  - A candidate that fails clean replay is demoted to N/A, never reported.
  - Gate 0 — answer all three before writing the report, for each candidate
    that passed clean replay (adapted from hunt-xss Gate 0; canary-only, so
    no exfiltration is ever demonstrated or claimed):
    1. **What can the attacker DO right now?** The canary proves JavaScript
       executes in the victim's origin through this sink. State the concrete
       capability that execution in that origin gives — for example, running
       script in an authenticated victim's session on the target domain and
       acting through the app's own same-origin endpoints as that victim.
       "The title changed" on its own is not an answer: say what the
       execution represents in terms of access. Do not claim cookie, token,
       or data exfiltration — the canary never exfiltrates anything.
    2. **What does the victim LOSE?** The victim must lose something real:
       session control (actions performed as the victim), sensitive data the
       executed script can reach in that origin, money (a financial action
       performed without consent), or trust (credential phishing via DOM
       manipulation). If the candidate is self-only — the canary executes
       only in the operator's own session and cannot reach another user —
       the answer is "nothing another user loses", and the candidate stays
       kill-listed, never a finding.
    3. **Can it be reproduced in 10 minutes from scratch?** The report must
       carry a self-contained step sequence (surface, input path, sink
       file:line, fresh-token canary) that any reviewer can follow without
       prior setup, firing in a current browser with no special
       configuration. If it only works in an outdated browser or needs a
       specific extension installed, it is not reportable.
    A candidate that cannot answer all three concretely is not a finding,
    even if the canary executed and the replay passed.
  - Confirm every produced artifact exists and is non-zero; confirm
    `scope.md`, `sink-map.tsv`, and the probe JSON files are present or
    explicitly N/A with a reason.
  - Write `reports/xss-rsc-llm-summary.md` from local artifacts only, using
    the reporting template below. Redact tokens, cookies, and secrets; report
    the sink path and the boolean evidence, not the payload or page content.
  - Mark `rl.1`–`rl.5` `[x]` only when their artifacts exist and are
    verifiable. If a step does not apply (for example no RSC or LLM surface),
    leave it `[ ]` and add `N/A: <reason>`.
  - Stop. Do not start another phase.
  - artifact: `workspace/<target>/reports/xss-rsc-llm-summary.md`
  - log: `workspace/<target>/logs/04g-xss-rsc-llm.log`

Final checks:

```bash
/usr/bin/find "$BASE/analyzed/xss-rsc-llm" -type f -size 0 -print
/usr/bin/wc -l "$BASE/analyzed/xss-rsc-llm/sink-map.tsv" "$BASE/analyzed/xss-rsc-llm/replay.tsv"
/usr/bin/grep -c '^' "$BASE/logs/04g-xss-rsc-llm.log"
/usr/bin/stat -c '%a %n' "$BASE/analyzed/xss-rsc-llm/server-action.json" "$BASE/analyzed/xss-rsc-llm/llm-render.json" "$BASE/analyzed/xss-rsc-llm/rag-render.json" 2>/dev/null
```

## Checklist append block

Run once in `rl.1`. It appends the same items used above, so the reviewer can
verify paths.

```bash
BASE="workspace/app.example.com"
[ -f "$BASE/checklist.md" ] || : > "$BASE/checklist.md"

if ! /usr/bin/grep -q '`rl.1`' "$BASE/checklist.md"; then
  /usr/bin/printf '%s\n' \
    '' '## XSS RSC / Server Actions + LLM output' \
    '- [ ] `rl.1` Initialize workspace, confirm authorization, load prior evidence' \
    '  - artifact: `workspace/<target>/analyzed/xss-rsc-llm/scope.md`' \
    '  - log: `workspace/<target>/logs/04g-xss-rsc-llm.log`' \
    '- [ ] `rl.2` Trace RSC / Server Action data into raw-HTML sinks' \
    '  - artifact: `workspace/<target>/analyzed/xss-rsc-llm/sink-map.tsv`' \
    '  - log: `workspace/<target>/logs/04g-xss-rsc-llm.log`' \
    '- [ ] `rl.3` Send a canary through a Server Action and record the round-trip' \
    '  - artifact: `workspace/<target>/analyzed/xss-rsc-llm/server-action.json`' \
    '  - log: `workspace/<target>/logs/04g-xss-rsc-llm.log`' \
    '- [ ] `rl.4` Ask the operator'"'"'s own chat session to emit the canary HTML' \
    '  - artifact: `workspace/<target>/analyzed/xss-rsc-llm/llm-render.json`' \
    '  - artifact (conditional RAG sub-check only): `workspace/<target>/analyzed/xss-rsc-llm/rag-render.json`' \
    '  - log: `workspace/<target>/logs/04g-xss-rsc-llm.log`' \
    '- [ ] `rl.5` Replay candidates cleanly, apply the kill-list, verify, report' \
    '  - artifact: `workspace/<target>/reports/xss-rsc-llm-summary.md`' \
    '  - log: `workspace/<target>/logs/04g-xss-rsc-llm.log`' \
    >> "$BASE/checklist.md"
fi
```

## Reporting

`reports/xss-rsc-llm-summary.md` must be reproducible from local artifacts:

```markdown
# XSS RSC / LLM Summary — <target>

- Program: <program name>, scope entry `<host>`
- Authorization: <policy clause or report reference>
- Result: confirmed | not confirmed | no RSC or LLM surface
- Surfaces tested: Server Action round-trip | LLM-output rendering | RAG-poisoning render (conditional) | none
- Evidence: `analyzed/xss-rsc-llm/<file>` (counts and booleans only)

## Confirmed

| # | Surface | Sink (file:line) | Source field | Observed execution | Confidence |
| --- | --- | --- | --- | --- | --- |
| 1 | <Server Action / LLM> | <file:line> | <field> | canary executed in own session, clean replay passed | high |

## Kill-list (N/A, not findings)

- <sink / candidate>: <reason — auto-escaping / sanitizer / self-only / CSP-blocked / replay failed>

## Not applicable

- <rl.2 / rl.3 / rl.4>: <reason — no RSC surface / no LLM chat surface / no session>

## Data handling

- Operator data only: canary executed in the operator's own session
- Redactions applied: cookies, tokens, canary values, identifiers

## Limitations

- Surfaces not present or not testable: ...
- Rate limits, CAPTCHAs, or lockouts encountered: ...
```

Do not include cookies, bearer tokens, canary token values, response bodies,
or page content. State severity only where the evidence supports it; "canary
executed in own session and passed clean replay" is stronger than "sink
exists". Submit through the program's channel and keep the local evidence
directory private.

## Failure handling

- Authorization or scope unclear: stop before `rl.2`, leave items unchecked.
- Policy forbids active XSS testing: stop after `rl.1`, record the policy
  clause; `rl.2` may still be completed as a read-only sink map, but `rl.3`
  and `rl.4` do not run.
- Missing Phase 02 inputs: complete `rl.2` from whatever `analyzed/` exists,
  record the gap, and mark untestable sinks N/A with a reason.
- No RSC / Server Actions surface and no LLM chat surface: mark `rl.2`–`rl.4`
  N/A with a reason, leave items `[ ]`, still write the summary.
- Missing Phase 03 session: do not run `rl.3` or `rl.4`; record the gap and
  mark them N/A with a reason. Never substitute another user's session.
- Unreachable target: stop the active steps, record the failure, still write
  the summary.
- Rate limiting, lockout, or CAPTCHA: stop immediately, record the control as
  working, and do not attempt to defeat it.
- Missing Playwright/Chromium: the prober exits 127 with an install hint —
  treat that as a skip, not a failure; mark `rl.3`/`rl.4` N/A with the
  reason, log the hint, and do not fabricate artifacts.
- Candidate failing clean replay: demote to N/A, never report.
- Any non-zero script exit other than 127: keep the item unchecked, log the
  reason, and do not fabricate artifacts.
- Backlog (not built, not tested here): Speculation Rules API prefetch abuse
  and Wasm-assisted filter bypass are out of scope for this skill — record as
  a follow-up idea only; do not build a check for either.

## Limitations

- A sink found in JS is only a candidate until a canary executes in the
  operator's own browser session and passes clean replay.
- HTTP responses alone prove nothing: an unescaped canary in a response body
  that never reaches a raw-HTML sink is not execution.
- LLM behaviour is non-deterministic: a refusal or paraphrase is a
  non-result, not a bypass attempt, and the skill does not rephrase or
  escalate the prompt.
- RAG retrieval is non-deterministic: a reply that does not retrieve the
  operator's document is a non-result, not a bypass attempt, and the skill
  does not re-upload or re-ask to force retrieval.
- CSP, Trusted Types, and sanitizer behaviour are recorded as observed; the
  skill does not attempt to bypass them.
- Server Action and chat flows that need multi-step, phone, or OAuth-only
  handling may need manual operation; note the gap instead of forcing the flow.
- Findings are only as good as the observed delta. A canary that appears as
  escaped text is neutralized, not vulnerable.
