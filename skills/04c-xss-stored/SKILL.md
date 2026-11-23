---
name: xss-stored
description: Tests stored cross-site scripting on an authorized bug bounty or penetration-test target, using canary-only payloads submitted to the operator's own disposable accounts and rendered as a second own account, covering plain HTML fields, markdown renderers, and SVG uploads.
mode: active
---

# Stored XSS

## Objective

Find and prove stored cross-site scripting (XSS) on one authorized bug bounty
or penetration-test target. A finding is proven only when a canary payload
submitted by one of the operator's own disposable accounts executes in the
browser of the operator's second own account (or on a public/share render path
of the operator's own content), in a clean replay, with the storage request and
the render request both recorded.

Do not chase flags, planted artifacts, or challenge goals. This skill targets
real programs: the impact is script execution in another account's session
context on the target origin, and the evidence is a canary marker firing in
the operator's own Playwright session — never data taken from another user.

This is an active, single-target skill. Run it only against a host that the
program lists in scope and for which you have authorization for stored-XSS
testing. Do not chain into another phase. Reflected XSS, DOM XSS, mXSS
sanitizer-bypass research, and postMessage XSS are out of scope here; use the
dedicated reflected/DOM skills for those. SVG handling is covered only as a
storage-and-serving check in `st.5`.

## Rules of engagement

Read `AGENTS.md` and the program policy first. These rules narrow them.

### Policy gate (AGENTS.md §1)

`AGENTS.md` §1 says discovery is read-only and forbids exploiting, fuzzing,
brute-forcing, or bypassing authentication. This skill is an active skill in
the Phase 03 family, exactly like `03b-auth-bypass`, `03c-2fa-bypass`, and
`03d-403-bypass`: it sends state-changing requests, so it runs **only** when
the program's written policy explicitly permits active stored-XSS testing on
the target, and only inside the scope recorded in `st.1`. If that permission
is missing, unclear, or narrower than the surface you want to test, stop
before `st.2` and ask. The policy gate is a precondition, not a formality:
no active request is sent until `analyzed/xss-stored/scope.md` records the
program name, the in-scope host, and the policy clause that permits this
testing.

- Authorization is a precondition. Record the program name, the in-scope
  entry, and the policy clause in `st.1`. If any is missing, stop and ask.
- Stay inside the listed scope and the policy's exclusions. Out-of-scope
  hosts, uncovered wildcards, and third-party services are off limits.
- Host must match scope. Refuse `localhost`, loopback, RFC-1918, link-local,
  and metadata hosts (`169.254.169.254` and equivalents) unless that host is
  explicitly listed in scope. The script enforces this; do not override it
  by hand.
- Bounded requests: default 80 per run, hard cap 300. More than 120 requests
  requires `--confirm-authorized`. Rate default 2 req/s; `--rate 0` is
  rejected. Stop at the first lockout, `429`, or CAPTCHA signal, and at the
  first confirmed execution per surface.
- Canary-only payloads. Every payload in `payloads/` carries a unique run
  token and does exactly one of two things in the operator's own Playwright
  session: change `document.title` to include the token, or write a console
  marker containing the token. No cookie, `localStorage`, or token
  exfiltration; no `fetch` to an external collector; no keylogging; no
  payload that writes to, modifies, or reads another user's data.
- Marker discipline (one format, everywhere). The run token is always
  `cbbx` + 10 lowercase hex chars (for example `cbbx9f3a1c7d2e`), generated
  fresh per run (`cbbx` + the first 10 hex chars of a random UUID). It is a
  unique random alphanumeric string, 8+ chars, with no English words and no
  protocol keywords — never `test`, `marker`, `evil`, `attacker`, `payload`,
  `javascript`, or `script`, and never a word that already appears on the
  page (a marker that occurs naturally is a false-positive trap; pick a
  fresh one). The prober warns on stderr when a token does not match the
  `cbbx` format; the warning does not stop the run. Never reuse a token
  across targets.
- Never involve a real admin or another user's content. Submit only to the
  operator's own disposable accounts (labels A and B, from Phase 03).
  Admin-context impact is **inferred** from the render path — a stored value
  that renders unsanitized on a shared, public, or moderation-adjacent page
  the operator can already view as their own second account — never
  demonstrated on a real person. Never ask a real admin or staff member to
  view content, never send them a link, and never create a backdoor admin.
- No denial of service, no account lockout, no destructive writes, no
  changes to another user's state. Submit the minimum that answers the
  question: one canary per field per surface, then stop on execution.
- Do not solve, purchase, or outsource CAPTCHAs. If a control blocks the
  flow, record it and stop.
- Treat cookies, tokens, and secrets as sensitive: write them to `0600`
  files under `workspace/<target>/` only, never print them in chat or
  reports, and never replay a session against another host. Redact
  cookies, tokens, and secrets in logs and reports.
- Log redacted counts and booleans. Do not paste response bodies, cookies,
  or tokens into the log, chat, or report. Record the storage request and
  the render request (method, path, status, lengths) for every candidate.
- Stop the run on the first confirmed execution per surface. Continued
  submissions after a hit add risk without adding evidence.
- Report through the program's channel, never publicly, and follow its
  disclosure timeline.

## Inputs

- `<target>`: authorized lowercase hostname, for example `app.example.com`.
- Base URL in scope, for example `https://app.example.com`.
- `workspace/<target>/` prepared by earlier phases, with Phase 02 outputs
  (`analyzed/extracted/routes.txt`, `reports/js_audit_summary.md`) and a
  Phase 03 session with **two** disposable accounts:
  `auth/<label>.env`, `auth/<label>_storage.json`, `auth/accounts.tsv`
  (labels A and B; by default `user1` and `user2`). If the second account is
  missing, stop at `st.1` — a stored-XSS proof needs a second own account.
- Playwright + Chromium; Python 3 standard library + `requests`.
- Payload data files under `skills/04c-xss-stored/payloads/` (canary-only;
  `__TOKEN__` is replaced at run time with the unique run token).

Tooling check (redirect to the phase log):

```bash
BASE="workspace/app.example.com"
/usr/bin/mkdir -p "$BASE/logs" "$BASE/analyzed/xss-stored" "$BASE/reports"
{
  /usr/bin/python3 -c 'from playwright.sync_api import sync_playwright; print("playwright ok")'
  /usr/bin/python3 -c 'import requests; print("requests", requests.__version__)'
  /usr/bin/ls -l "$BASE/auth/accounts.tsv"
} >> "$BASE/logs/04c-xss-stored.log" 2>&1
```

If a tool is missing, record the failure, use the documented fallback, and
never install silently. If Playwright is missing, `probe_stored_xss.py`
exits 127 (skipped) and prints an install hint (`pip install playwright &&
playwright install chromium`); record the step as `N/A: Playwright
missing`, not a failure. If `accounts.tsv` lists fewer than two labels, stop.

## Read first

1. `AGENTS.md`
2. `workspace/<target>/checklist.md` (existing items only; do not overwrite)
3. `workspace/<target>/analyzed/extracted/routes.txt` and
   `workspace/<target>/reports/js_audit_summary.md` if present
4. `workspace/<target>/auth/accounts.tsv` — confirm labels A and B exist
5. `skills/04c-xss-stored/payloads/canary-basic.txt` (payload list only;
   never paste a payload value into chat)

## Output contract

| Path | Contents | Step |
| --- | --- | --- |
| `workspace/<target>/analyzed/xss-stored/scope.md` | Program, scope entry, policy clause, labels A/B | `st.1` |
| `workspace/<target>/analyzed/xss-stored/surfaces.tsv` | Candidate stored fields and render paths, from Phase 02 | `st.1` |
| `workspace/<target>/analyzed/xss-stored/submissions.tsv` | Storage request per canary: field, payload id, status | `st.2` |
| `workspace/<target>/analyzed/xss-stored/probe/*.json` | Per-canary detailed JSON evidence (one file per invocation) | `st.2` |
| `workspace/<target>/analyzed/xss-stored/renders.tsv` | Render request per canary: viewer, URL, title/marker result | `st.3` |
| `workspace/<target>/analyzed/xss-stored/markdown.tsv` | Markdown canary results, scheme vs allowlist split | `st.4` |
| `workspace/<target>/analyzed/xss-stored/svg.tsv` | SVG upload result: serving headers, inline vs sandboxed | `st.5` |
| `workspace/<target>/analyzed/xss-stored/svg-canary.svg` | The uploaded canary SVG (operator-owned content only) | `st.5` |
| `workspace/<target>/analyzed/xss-stored/storage-override.tsv` | S3/MinIO Content-Type override results (conditional sub-check) | `st.5` |
| `workspace/<target>/analyzed/xss-stored/replay.tsv` | Clean-replay verdict per candidate | `st.6` |
| `workspace/<target>/analyzed/xss-stored/findings.tsv` | Confirmed findings only, with evidence paths | `st.6` |
| `workspace/<target>/reports/xss-stored-summary.md` | Findings, evidence paths, limitations | `st.6` |
| `workspace/<target>/logs/04c-xss-stored.log` | Redacted operational log | all |
| `workspace/<target>/checklist.md` | Appended `st.1`–`st.6` items | `st.1` |

Checklist items are prefixed `st.` so they never collide with the `01.`–`04.`,
`ab.`, or `auth.` items written by earlier skills.

## Scripts

| Script | Purpose |
| --- | --- |
| `scripts/probe_stored_xss.py` | Playwright submit + render prober for one canary: enforces the scope/rate/confirm gates, submits as account A, renders as account B, records title/console-marker execution, CSP, and request count at mode `0600`; `--baseline` renders without submitting (baseline check); exits 127 (skipped, with an install hint) when Playwright/Chromium is missing, not a failure |

Payloads ship as data files, not code, so `SKILL.md` stays short:

| File | Purpose |
| --- | --- |
| `payloads/canary-basic.txt` | Plain-HTML canaries: `img`/`video`/`source onerror`, `svg onload` (incl. slash-separator), `script` (standalone and inside `svg`), `details open ontoggle`, attribute-breakout, comment-breakout, input `autofocus`/`onfocus`, `iframe javascript:` src, CSS-animation event |
| `payloads/canary-markdown.txt` | Markdown canaries: link/image schemes, tested separately from element allowlists; also diagram-injection canaries (`md-kroki-plantuml`, `md-mermaid-label`) and an RDoc canary (`md-rdoc-link-javascript`), conditional on the target rendering diagrams / RDoc |
| `payloads/canary-svg.txt` | Canary SVG file content: `svg onload`, `script`, `foreignObject`, and CSS-animation variants |

Every payload uses `__TOKEN__` as the run token. Replace it with a unique
`cbbx` token per run (for example `cbbx9f3a1c7d2e` — see the marker
discipline in the rules above); never reuse a token across targets, and
never put a real URL, cookie, or exfiltration target in a payload. Read a
payload file's `--help` equivalent — its header comment — before use.

## Triage map

Start with the observation you already have; do not run every surface.

| Observation | First technique | Step |
| --- | --- | --- |
| Profile, comment, ticket, or file-name field stores raw HTML | Basic canary submit + render as account B | `st.2`–`st.3` |
| Field renders through `innerHTML` / `dangerouslySetInnerHTML` / `v-html` in Phase 02 | Basic canary on that field first | `st.2`–`st.3` |
| Field supports markdown (comment, wiki, issue, chat) | Markdown canary set, schemes before elements | `st.4` |
| Markdown link/image accepts `javascript:` / `data:text/html` | Scheme finding; confirm click is not required for the stored case | `st.4` |
| Markdown strips tags but keeps raw HTML passthrough | Element-allowlist canary (`img`, `svg`, `iframe`) | `st.4` |
| Wiki/doc field renders diagrams (Kroki/Mermaid/PlantUML) | Diagram-injection canary (`md-kroki-plantuml`, `md-mermaid-label`) | `st.4` |
| Field renders RDoc (Rails/Ruby docs) | RDoc `link:javascript:` canary (`md-rdoc-link-javascript`) | `st.4` |
| File upload accepts SVG and serves it same-origin | SVG upload check | `st.5` |
| Uploads served from target-origin S3/MinIO storage | Content-Type override check (`?response-content-type=text/html`) | `st.5` |
| SVG served with `Content-Disposition: attachment` or sandboxed origin | N/A; record headers, stop | `st.5` |
| Storage override refused (anonymous override rejected / no change) | N/A; record the response, stop — do not sign requests to the target's bucket | `st.5` |
| Value renders only for the submitting account, with no share/public path | Self-only; kill-list N/A, do not report | `st.6` |
| CSP blocks the canary (`script-src` without `unsafe-inline`, no event-handler sink) | CSP-blocked; kill-list N/A | `st.6` |

## Phase steps

### st.1 Initialize, confirm scope, load prior evidence

- [ ] `st.1` Initialize workspace, confirm authorization, load prior evidence
  - Normalize `<target>`; reject `/`, `..`, whitespace, and shell metacharacters.
  - Require the workspace to be exactly `workspace/<target>`.
  - Record the program name, scope entry, and authorization/policy clause
    that permits stored-XSS testing in `analyzed/xss-stored/scope.md`
    **before** sending any active request. If any is missing, stop and ask.
  - Confirm Phase 03 produced **two** disposable accounts; record labels A
    and B (for example `user1`, `user2`) from `auth/accounts.tsv`. If the
    second account is missing, stop, record the reason, leave items `[ ]`.
  - Confirm the host is in scope; refuse localhost / RFC-1918 / metadata
    hosts unless explicitly listed in scope.
  - Create `analyzed/xss-stored/`, `reports/`, and `logs/` if absent.
  - Append the `st.1`–`st.6` items only if `st.1` is not already present.
  - Read prior routes and JS findings; list candidate stored fields and
    their render paths in `surfaces.tsv` without requesting them yet.
  - artifact: `workspace/<target>/analyzed/xss-stored/scope.md`
  - artifact: `workspace/<target>/analyzed/xss-stored/surfaces.tsv`
  - log: `workspace/<target>/logs/04c-xss-stored.log`

```bash
TARGET="app.example.com"          # replace with the authorized target
BASE_URL="https://app.example.com" # replace with the in-scope base URL
BASE="workspace/$TARGET"
LOGLINE="$(/usr/bin/date -u +%FT%TZ) phase=04c skill=xss-stored target=$TARGET"
/usr/bin/mkdir -p "$BASE/logs" "$BASE/analyzed/xss-stored" "$BASE/reports"
/usr/bin/printf '%s step=st.1 scope=recorded base=%s\n' "$LOGLINE" "$BASE_URL" \
  >> "$BASE/logs/04c-xss-stored.log"
```

Candidate stored surfaces to collect from prior evidence, without probing yet:

- profile name, bio, signature; comment body; ticket title/description;
  file name; project/team description; tag name; annotation text
- email display name / subject (operator's own disposable mailboxes only;
  render in account B's inbox view — see `st.2`)
- the render path for each field: own profile, other-user profile, public
  page, shared link, list view, notification/preview
- markdown renderers (`marked`, `markdown-it`, `markdown-to-jsx`, `remark`)
  and sanitizers (`DOMPurify`, `sanitize-html`, `bleach`) with versions,
  from Phase 02
- diagram renderers (Kroki/Mermaid/PlantUML) and RDoc rendering, where the
  target has them — they are conditional sub-checks in `st.4`, not defaults
- file-upload endpoints that accept images, and how uploaded files are served
  — including whether uploaded objects are served from target-origin
  S3/MinIO-compatible storage (conditional sub-check in `st.5`)
- dangerous sinks on the render path: `innerHTML`, `outerHTML`,
  `dangerouslySetInnerHTML`, `v-html`, `document.write`

`surfaces.tsv` columns:
`field  submit_path  render_path  renderer_or_sink  accounts_needed`

### st.2 Submit canary payloads as account A

Submit only to the operator's own disposable account A, only to fields in
`surfaces.tsv`, one canary per field per surface. Never submit to another
user's content, never submit to a real admin, and never submit a payload
that exfiltrates anything.

- [ ] `st.2` Submit canary payloads to account A's own fields
  - Baseline check first, per field: render the field as account B with no
    payload stored yet (`--baseline`, below) and record the pre-payload
    title/console output in `renders.tsv` with payload id `baseline`. The
    run token must be absent from that baseline render — if it already
    appears, the token (or a word in it) occurs naturally on the page and is
    a false-positive trap; generate a fresh `cbbx` token and re-run the
    baseline before claiming any stored reflection. Never claim a stored
    reflection without a recorded baseline for that field.
  - Use a fresh unique run token for every payload (format `cbbx` + 10
    lowercase hex chars, for example `cbbx9f3a1c7d2e`); record the token id,
    never the token's effect beyond the marker, in the TSV.
  - Submit from `payloads/canary-basic.txt` first: one `img onerror`
    canary, one `svg onload` canary, one attribute-breakout canary.
  - Fields, in order: profile, comment, ticket, file name. Skip a field
    the target does not have; record the skip with a reason.
  - `--field-selector` and `--submit-selector` are required per target:
    every app's form differs, so the command below shows placeholders —
    replace them with the target's actual selectors. Without them the
    prober loads the pages but submits nothing.
  - File-name field: submit a canary-bearing filename (payload id
    `basic-filename-reflection`) and render the listing/preview page as
    account B; the filename is a stored value like any other field.
  - Email-render check (conditional, own accounts only): if the target
    sends email to the operator's own disposable mailbox (for example an
    invite/share flow) and exposes an inbox view the operator can open as
    their own second account, submit a canary display name / subject as A,
    then render the message in B's inbox view. Never direct email at a real
    admin or support inbox, never view another user's inbox, and never use
    a real person's address.
  - Record the storage request for each submission: method, path, status,
    and body length — never the cookie or token — in `submissions.tsv`.
  - Stop submitting to a surface at the first confirmed execution (see
    `st.3`); do not keep submitting variants after a hit.
  - artifact: `workspace/<target>/analyzed/xss-stored/submissions.tsv`
  - log: `workspace/<target>/logs/04c-xss-stored.log`

```bash
/usr/bin/python3 skills/04c-xss-stored/scripts/probe_stored_xss.py \
  --target "$TARGET" --base-url "$BASE_URL" \
  --storage-submit "$BASE/auth/user1_storage.json" \
  --storage-render "$BASE/auth/user2_storage.json" \
  --submit-url "$BASE_URL/profile/edit" \
  --render-url "$BASE_URL/profile/user1" \
  --field-selector '<css selector of the field>' \
  --submit-selector '<css selector of the submit button>' \
  --field profile-bio \
  --payload-file skills/04c-xss-stored/payloads/canary-basic.txt \
  --payload-id basic-img-onerror --token "cbbx9f3a1c7d2e" \
  --out "$BASE/analyzed/xss-stored/probe/basic-img-onerror.json" \
  --submissions-tsv "$BASE/analyzed/xss-stored/submissions.tsv" \
  --renders-tsv "$BASE/analyzed/xss-stored/renders.tsv" \
  >> "$BASE/logs/04c-xss-stored.log" 2>&1
```

Baseline render (no submit) for the same field, before any canary:

```bash
/usr/bin/python3 skills/04c-xss-stored/scripts/probe_stored_xss.py \
  --target "$TARGET" --base-url "$BASE_URL" \
  --baseline \
  --storage-render "$BASE/auth/user2_storage.json" \
  --render-url "$BASE_URL/profile/user1" \
  --field profile-bio \
  --payload-file skills/04c-xss-stored/payloads/canary-basic.txt \
  --payload-id basic-img-onerror --token "cbbx9f3a1c7d2e" \
  --out "$BASE/analyzed/xss-stored/probe/baseline-profile-bio.json" \
  --renders-tsv "$BASE/analyzed/xss-stored/renders.tsv" \
  >> "$BASE/logs/04c-xss-stored.log" 2>&1
```

The baseline row in `renders.tsv` has payload id `baseline` and
`executed=no` when the token is absent, as it must be before any payload is
stored. If it reads `executed=yes`, stop: the token already appears on the
page — generate a fresh token and re-run the baseline.

`submissions.tsv` columns:
`payload_id  field  submit_path  submit_status  stored  token_id`

If a submission returns `429`, a lockout, or a CAPTCHA, stop immediately,
record the control as working, and leave the remaining items `[ ]`.
If a field rejects the payload at submit time (validation error, stripped
on save), record `stored=no` and move on — that is a negative result, not
a failure.

### st.3 Render as account B and on public/share paths

A stored value is only a candidate when it executes for a viewer other
than the submitter. Render every stored canary as account B, then on each
public or share render path for the operator's own content that account B
can already reach without involving any other person.

- [ ] `st.3` Render stored canaries as account B and on public/share paths
  - For each stored canary, load the render URL in a fresh Playwright
    context as account B and record: HTTP status, `Content-Security-Policy`
    header presence, `document.title` before/after, and whether the console
    marker fired. The script writes this to `renders.tsv` at mode `0600`.
  - Also render each public/share path (profile page, shared link, list
    view) for the same stored content; record the storage request and the
    render request separately for each.
  - A canary counts as executed only when the title changes to include the
    run token or the console marker fires in account B's session. Reflected
    rendering of the raw value with no script-capable sink is not execution.
  - Stop at the first confirmed execution per surface; record it and do
    not re-render it repeatedly.
  - artifact: `workspace/<target>/analyzed/xss-stored/renders.tsv`
  - log: `workspace/<target>/logs/04c-xss-stored.log`

`renders.tsv` columns:
`payload_id  field  render_path  viewer  render_status  csp  title_changed  console_marker  executed`

Read only the summary fields:

```bash
/usr/bin/awk -F'\t' '$9 == "yes" {print $1"\t"$2"\t"$3"\t"$4}' \
  "$BASE/analyzed/xss-stored/renders.tsv" | /usr/bin/sort -u
```

What to look for:

- **Executed as B**: title or console marker fires — a candidate for `st.6`.
- **Stored but inert**: value appears escaped or as plain text — record
  `executed=no`; do not escalate it.
- **CSP blocked**: the payload is present in the DOM but the browser blocks
  execution — kill-list N/A in `st.6`, with the CSP recorded.
- **Self-only**: executes only when account A views its own content, with
  no render path account B (or the public) can reach — kill-list N/A.

### st.4 Markdown canary set

Test link/image schemes separately from element allowlists: a renderer can
block dangerous schemes while still passing through raw HTML, or allow safe
schemes while stripping dangerous elements, and the two failures need
different evidence.

- [ ] `st.4` Run the markdown canary set on markdown-capable fields
  - Use only markdown-capable fields from `surfaces.tsv` (comment, wiki,
    issue, chat). Skip this step with `N/A: no markdown field` if none exist.
  - Scheme set first, one canary each, from `payloads/canary-markdown.txt`:
    `javascript:` link, `javascript:` image, `data:text/html` link,
    `vbscript:` link (where the renderer claims to support it),
    entity-encoded-colon, entity-encoded-tab, mixed-case-scheme, and
    newline-broken protocol variants. Record whether the rendered link is clickable and
    whether it executes without a click — a stored finding needs execution
    on render, not only on click, unless the program's policy treats a
    click-required stored link as in scope; record which it is.
  - Element-allowlist set second, one canary each: raw `<img onerror>`,
    raw `<svg onload>`, raw `<iframe src="javascript:…">` (markdown-to-jsx
    iframe-`src` family, CVE-2024-21535 pattern). Record whether the element
    survives the renderer/sanitizer and whether it executes on render.
  - Diagram-injection set (conditional — only if the target renders diagrams
    from markdown/wiki fields): one canary each from
    `payloads/canary-markdown.txt`, `md-kroki-plantuml` (a Kroki fenced
    block whose PlantUML body carries a canary `<script>`) and
    `md-mermaid-label` (a Mermaid node label carrying a canary
    `<img onerror>`). Submit as account A to the operator's own content
    only, render as B. Record test class `diagram` in `markdown.tsv`.
    A diagram that renders as a static image/SVG with no script execution
    is N/A, not a finding.
  - RDoc set (conditional — only if the target renders RDoc, for example a
    Rails/Ruby documentation field): one canary,
    `md-rdoc-link-javascript` (`link:javascript:` carrying a canary
    `document.title` assignment). Submit as A, render as B. Record test
    class `rdoc` in `markdown.tsv`. A `javascript:` link that only executes
    on click is click-required, not execution on render — record which it
    is, as with the scheme set.
  - Record the renderer and sanitizer (name and version, from Phase 02)
    for each result; a patched sanitizer version is a kill-list N/A.
  - Clipboard-paste check (conditional, manual): if Phase 02 found a paste
    handler that builds HTML from clipboard data in a rich-text editor,
    paste a canary HTML fragment from the operator's own clipboard into
    the editor in the operator's own Playwright session (account A), then
    render as B. Record the paste, the render, and the verdict in
    `markdown.tsv` with test class `paste`. The prober does not automate
    clipboard paste; do this by hand within the same budget and gates.
  - artifact: `workspace/<target>/analyzed/xss-stored/markdown.tsv`
  - log: `workspace/<target>/logs/04c-xss-stored.log`

`markdown.tsv` columns:
`payload_id  field  test_class  rendered  executed  renderer  sanitizer`

Test classes are `scheme`, `element-allowlist`, `diagram`, and `rdoc` —
never mix them in one row. A scheme that is neutralised and an element that
is stripped are two separate negative results.

### st.5 SVG upload check

An uploaded SVG is stored XSS only when the server serves it in a way that
lets a browser execute it in the target origin.

- [ ] `st.5` Upload a canary SVG and record how it is served
  - Upload one canary SVG from `payloads/canary-svg.txt` (saved as
    `svg-canary.svg`) through the target's own file-upload flow, as account
    A, to the operator's own content only.
  - Record the upload response (status, stored file URL) and then request
    the file URL as account B, recording `Content-Type`,
    `Content-Disposition`, `Content-Security-Policy`, and whether the
    response is served same-origin inline.
  - Finding: served same-origin inline as `image/svg+xml` (or with no
    `Content-Disposition: attachment` and no sandboxing) **and** the canary
    executes on render as account B. Record both facts.
  - N/A: served as `attachment`, served from a sandboxed/different origin,
    served with a CSP that blocks script, or the SVG is re-encoded/stripped
    on upload. Record the headers and stop; do not try to bypass the
    serving controls.
  - Also record the serving headers for any uploaded PDF or HTML file in
    `svg.tsv` (same columns): an HTML file served inline same-origin is
    tested exactly like the SVG — save one basic canary as `canary.html`,
    upload as A, render as B, and record `executed=yes` only if the canary
    fires. A PDF is recorded headers-only: this skill does not craft PDFs
    with embedded JavaScript.
  - SVG `<use>` variant (conditional): if the app allows `<use>` with
    `data:` / external `xlink:href` values, build the variant from the
    commented template in `payloads/canary-svg.txt` (base64-encode the
    svg-script variant with the run token substituted first) and test it
    the same way as the main SVG.
  - S3/MinIO Content-Type override check (conditional — only if the target
    serves operator-uploaded files from its own origin/subdomain through
    S3/MinIO-compatible storage, for example `cdn.<target>` or
    `<target>/uploads/`). Own bucket/account only: test only objects the
    operator uploaded as account A through the app's normal upload flow.
    Stage 1, serve-time probe (no payload): request an already-uploaded own
    object with `?response-content-type=text/html` and record the served
    `Content-Type` and `Content-Disposition`. Stage 2, only if the override
    changes the served type: upload a polyglot file through the normal
    upload flow as A — a valid image header followed by a canary
    `<script>document.title='__TOKEN__'</script>` with the run token
    substituted — then render the overridden URL
    (`?response-content-type=text/html`) as account B in Playwright and
    record whether the canary executes. Also test
    `?response-content-disposition=inline`. Finding: served same-origin
    inline as `text/html` (override honoured) **and** the canary executes
    on render as B. N/A: the override is refused (anonymous override
    rejected — S3 answers that response headers cannot be used for anonymous
    GETs), the served type does not change, the object is served from a
    third-party storage domain rather than the target origin, or a CDN in
    front of the bucket ignores the override. Never sign requests to the
    target's bucket, never use another account's objects, and never upload
    to a bucket the operator does not own through the app.
  - artifact: `workspace/<target>/analyzed/xss-stored/svg.tsv`
  - artifact: `workspace/<target>/analyzed/xss-stored/svg-canary.svg`
  - artifact: `workspace/<target>/analyzed/xss-stored/storage-override.tsv`
  - log: `workspace/<target>/logs/04c-xss-stored.log`

`svg.tsv` columns:
`upload_status  file_url_host  content_type  content_disposition  csp  same_origin_inline  executed`

`storage-override.tsv` columns:
`file_url_host  override_param  served_content_type  served_content_disposition  same_origin_inline  executed`

Check serving first, before claiming execution: an SVG that never renders
inline in the target origin cannot be stored XSS on this target, however
dangerous its contents look in isolation.

### st.6 Clean replay, kill-list, verify, report

Re-prove every candidate from scratch before reporting it. A candidate that
fails clean replay is demoted to N/A, never reported.

- [ ] `st.6` Clean replay, kill-list, verify outputs, write the summary
  - Clean replay per candidate: fresh browser contexts for A and B, fresh
    run token, re-submit the same canary to the same field, re-render as B
    on the same render path. Record the verdict in `replay.tsv`.
  - Apply the kill-list to every candidate that executed once but fails
    replay or matches a kill-list entry (below). Kill-list entries are N/A
    with a reason, never findings.
  - Write `reports/xss-stored-summary.md` from local artifacts only, and
    `findings.tsv` with confirmed findings only.
  - Mark `st.1`–`st.6` `[x]` only when their artifacts exist and are
    verifiable. If a step does not apply (for example `st.4` on a target
    with no markdown field, or `st.5` with no SVG upload), leave it `[ ]`
    and add `N/A: <reason>`.
  - Redact cookies, tokens, and secrets; report the storage and render
    paths, not the session values.
  - Stop. Do not start another phase.
  - artifact: `workspace/<target>/analyzed/xss-stored/replay.tsv`
  - artifact: `workspace/<target>/analyzed/xss-stored/findings.tsv`
  - artifact: `workspace/<target>/reports/xss-stored-summary.md`
  - log: `workspace/<target>/logs/04c-xss-stored.log`

Kill-list — all N/A with a reason, never reported as findings:

| Entry | Why it is N/A |
| --- | --- |
| Self-only execution | Executes only for the submitting account; no render path for account B or the public |
| CSP-blocked injection | Payload present in DOM but the browser blocks execution; record the CSP |
| HTML-only, no script-capable sink | Value renders as markup/text with no event handler, script, or `javascript:`/`data:` sink reaching execution |
| Patched sanitizer version | Renderer/sanitizer version is patched for the bypass attempted; record the version |
| Framework auto-escaping | React/Vue/Angular escaping neutralises the value on render; record the framework |
| Reflected XSS on unauthenticated static/logout/404 pages | Not stored; out of scope for this skill, and unauthenticated static pages are not a stored-XSS proof |

Gate 0 — answer all three before any finding is written to `findings.tsv`:

1. **What can the attacker DO right now?** State the concrete action the
   execution in account B's session represents — for example, script running
   in B's session context on the target origin, able to act as B — not just
   "the title changed". A title change proves execution; it is not the
   impact. Do not file as Critical without demonstrating terminal impact
   (account takeover, token/session theft, or privilege escalation); file
   as Medium otherwise.
2. **What does the victim LOSE?** Name what account B, as the stand-in
   victim, loses: session control, sensitive data, money (an action
   performed without consent), or trust. If the render path has no
   authenticated viewer, quantify what that viewer's browser is exposed to.
3. **Can it be reproduced in 10 minutes from scratch?** The clean-replay
   steps in `replay.tsv` must let any reviewer re-prove the finding in a
   current browser with no prior setup. If it only fires with special
   configuration, it is not report-ready.

OOB-gate lesson (adapted): in the source this skill draws on, a stored-XSS
claim required an out-of-band callback, and no callback in the window did
not by itself prove there was no vulnerability — but no claim was made
without confirmation either. This skill has no external callback by design:
the A/B render **is** the confirmation. No execution in account B's render
means "not confirmed here", never "proven safe"; and no finding is claimed
without that render firing in clean replay. Never plant a payload and wait
for a real admin or another user to view it, and never keep a listener open.

Documented chain (note only — no test step): self-XSS in a profile field
(`bio`, `display_name`, `signature`) combined with a CSRF-vulnerable
endpoint that mutates that field can turn self-XSS into stored XSS and
account takeover (victim visits an attacker page, the CSRF sets the victim's
own field to the payload, the victim's next profile view executes it).
Self-XSS stays on the kill-list: do not build a CSRF trigger, do not test
this chain, and never involve another user's account. The chain is recorded
here so a self-only result is recognised for what it is, not so it is
chased.

Service Worker persistence (escalation note, own session only): if a stored
canary executes, note whether script running in the operator's own
Playwright session could register a Service Worker from the target origin —
a registered worker persists across page loads until unregistered, turning a
transient execution into a persistent one. Assess this in the operator's own
disposable browser profile only; never register a Service Worker in another
user's browser, never leave one registered on the target origin, and close
the Playwright context (which discards the profile) as the cleanup. Record
the assessment in the summary's impact note; it is not a separate finding.

Final checks:

```bash
/usr/bin/find "$BASE/analyzed/xss-stored" -type f -size 0 -print
/usr/bin/wc -l "$BASE/analyzed/xss-stored/"*.tsv
/usr/bin/grep -c '^' "$BASE/logs/04c-xss-stored.log"
```

## Checklist append block

Run once in `st.1`. It appends the same items used above, so the reviewer can
verify paths.

```bash
BASE="workspace/app.example.com"
[ -f "$BASE/checklist.md" ] || : > "$BASE/checklist.md"

if ! /usr/bin/grep -q '`st.1`' "$BASE/checklist.md"; then
  /usr/bin/printf '%s\n' \
    '' '## Stored XSS — canary-only stored XSS' \
    '- [ ] `st.1` Initialize workspace, confirm authorization, load prior evidence' \
    '  - artifact: `workspace/<target>/analyzed/xss-stored/scope.md`' \
    '  - log: `workspace/<target>/logs/04c-xss-stored.log`' \
    '- [ ] `st.2` Submit canary payloads to account A'"'"'s own fields' \
    '  - artifact: `workspace/<target>/analyzed/xss-stored/submissions.tsv`' \
    '  - log: `workspace/<target>/logs/04c-xss-stored.log`' \
    '- [ ] `st.3` Render stored canaries as account B and on public/share paths' \
    '  - artifact: `workspace/<target>/analyzed/xss-stored/renders.tsv`' \
    '  - log: `workspace/<target>/logs/04c-xss-stored.log`' \
    '- [ ] `st.4` Run the markdown canary set on markdown-capable fields' \
    '  - artifact: `workspace/<target>/analyzed/xss-stored/markdown.tsv`' \
    '  - log: `workspace/<target>/logs/04c-xss-stored.log`' \
    '- [ ] `st.5` Upload a canary SVG and record how it is served' \
    '  - artifact: `workspace/<target>/analyzed/xss-stored/svg.tsv`' \
    '  - artifact: `workspace/<target>/analyzed/xss-stored/storage-override.tsv`' \
    '  - log: `workspace/<target>/logs/04c-xss-stored.log`' \
    '- [ ] `st.6` Clean replay, kill-list, verify outputs, write the summary' \
    '  - artifact: `workspace/<target>/reports/xss-stored-summary.md`' \
    '  - log: `workspace/<target>/logs/04c-xss-stored.log`' \
    >> "$BASE/checklist.md"
fi
```

## Reporting

`reports/xss-stored-summary.md` must be reproducible from local artifacts:

```markdown
# Stored XSS Summary — <target>

- Program: <program name>, scope entry `<host>`
- Authorization: <policy clause or report reference>
- Result: stored XSS confirmed | not confirmed
- Accounts used: A `<label>`, B `<label>` (disposable, operator-owned)
- Evidence: `analyzed/xss-stored/<file>` (counts only)

## Confirmed

| # | Field | Storage request | Render request | Viewer | Impact | Confidence |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | <e.g. comment body> | `POST /comments` | `GET /post/…` | account B | <script executes in B's session context> | high |

## Candidates (not confirmed)

- ...

## Kill-list (N/A with reason)

- <e.g. profile bio: self-only execution, no render path for account B>

## Data handling

- Other users' data accessed: none
- Admin involvement: none — admin-context impact inferred from the render path only
- Redactions applied: cookies, tokens, identifiers, values

## Limitations

- Out-of-scope hosts skipped: ...
- Rate limits, CAPTCHAs, or lockouts encountered: ...
- Markdown/SVG surfaces with no field on this target: ...
```

Do not include passwords, cookies, bearer tokens, customer data, or secret
values. Do not include a backdoor-admin, cookie-exfiltration, or
social-engineering step. State severity only where the evidence supports it;
"executed as account B in clean replay" is stronger than "stored value
reflects HTML". Submit through the program's channel and keep the local
evidence directory private.

## Failure handling

- Authorization or scope unclear: stop before `st.2`, leave items unchecked.
- Missing Phase 02 or Phase 03 inputs, including a missing second test
  account: stop, record the reason, leave items `[ ]`. Do not substitute a
  real account or another user's content.
- Unreachable target: stop, record the reason, leave items `[ ]`.
- Rate limiting, lockout, or CAPTCHA: stop immediately, record the control
  as working, and do not attempt to defeat it.
- No candidates: N/A with a reason, still write the summary.
- Candidate failing clean replay: demote to N/A, never report.
- No execution in account B's render: not confirmed here, never proven safe
  — and no finding is claimed without that confirmation (OOB-gate lesson;
  the A/B render replaces the external callback).
- Playwright/Chromium missing: the prober exits 127 (skipped) with an install
  hint. Record it as `N/A: Playwright missing`, not a failure, and do not
  fabricate artifacts.
- Confirmed impact: stop the phase, write the evidence, and report through
  the program. Do not pivot to exploitation, data collection, or admin
  contact.
- Any non-zero script exit: keep the item unchecked, log the reason, and do
  not fabricate artifacts.

## Limitations

- A stored value that only the submitting account can ever render is
  self-only and is not a finding on this skill.
- Click-required markdown links are reported as such; execution on render
  without a click is the stored-XSS bar unless the program says otherwise.
- SVG findings depend on serving headers and origin; an inline SVG on a
  sandboxed origin is N/A.
- Rich-text editors and sanitizer-version mismatches may need manual
  handling; note the gap instead of forcing the flow.
- Findings are only as good as the observed execution. A stored value that
  renders as escaped text is not XSS, and a `200` that renders the submit
  form again is not a render.
- A Content-Type override that only works on a third-party storage domain is
  cross-origin, not stored XSS on the target origin.
- Service Worker persistence is an impact note on a confirmed finding, not a
  finding of its own; no worker is ever left registered.
