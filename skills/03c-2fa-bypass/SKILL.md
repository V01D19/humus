---
name: 2fa-bypass
description: Tests two-factor and OTP verification on authorized bug bounty and penetration-test targets, covering verification-logic flaws, payload edge cases, OTP lifecycle and reuse, rate-limit and race windows, session and flow-state confusion, enrollment, disable, and backup-code controls.
mode: active
---

# Two-Factor & OTP Bypass

## Objective

Find and prove a weakness in a second-factor check on one authorized target. A
finding is proven by a minimal, reproducible delta: the post-2FA page loads, a
session is issued, or a protected action succeeds without a valid factor.

Do not chase flags or planted artifacts. This skill targets real programs: the
impact is account takeover or a broken authentication control, and the evidence is
a request/response shape, not captured data.

This is an active, single-target skill. Run it only against a host the program
lists in scope and only with authorization for authentication-flow testing. Do not
chain into another phase.

JWT and OAuth token attacks belong to a dedicated token skill. Enrollment policy
review, SMS-provider abuse, and SIM-swap are out of scope. This skill ends at the
second-factor boundary: how the code is issued, validated, replayed, throttled, and
bound to a session.

## Rules of engagement

Read `AGENTS.md` and the program policy first. These rules narrow them.

- Authorization is a precondition. Record the program name, the in-scope entry,
  and the policy clause that permits authentication-flow testing in `mfa.1`. If
  any is missing, stop and ask.
- Every cross-account test uses **two accounts you created** under the program's
  test-account process. Never point a cross-account check at a real customer or an
  account you do not control.
- A bypass that works against your own two accounts is the proof. Do not attempt
  to log in as another user to "confirm" it.
- Bound every code submission. Shape probes are capped at 40 requests per run.
  Guessing is opt-in: the walkthrough uses 10 `--repeat-bad` requests, the hard cap
  is 200, and anything above 10 requires `--confirm-authorized`. Stop at the first
  lockout signal.
- Bound SMS/email sends. Default: 5 resend requests per run. More is a spam and
  cost problem, not a finding. Never loop a resend endpoint.
- No denial of service, no lockout abuse, no mass account creation, no bulk SMS.
- Response and status tampering happen in your own proxy session. Never forward a
  tampered `success:true`, a rewritten `4xx`, or a swapped account id toward
  another user's flow.
- CSRF proof is allowed only against your own account and only as a local HTML
  file. Do not host it, do not send it to anyone, and do not target a real user.
- Clickjacking is verified by reading frame headers and, at most, a local
  same-origin iframe. Never deploy a live trap.
- Do not solve, purchase, or outsource CAPTCHAs. If one appears, record it and
  stop.
- Treat OTPs, backup codes, reset links, cookies, and session tokens as sensitive.
  Write them to `0600` files under `analyzed/2fa-bypass/`, never print them in
  chat, logs, or reports, and never replay them against another host.
- Log counts and booleans. Do not paste response bodies, codes, cookies, phone
  numbers, or email addresses into the log.
- Stop the run on the first confirmed impact and report through the program.

## Inputs

- `<target>`: authorized lowercase hostname, for example `app.example.com`.
- Base URL in scope, for example `http://app.example.com`.
- `workspace/<target>/` prepared by an earlier phase; create missing
  subdirectories here if needed.
- Two disposable accounts `A` and `B` from `03-login-process`, including
  `auth/<label>.env` and `auth/accounts.tsv`.
- The verify, resend, disable, and backup-code endpoints, observed in `mfa.2`.
- Python 3 with `requests`; `curl`.

Tooling check (redirect to the phase log):

```bash
BASE="workspace/app.example.com"
/usr/bin/mkdir -p "$BASE/logs" "$BASE/analyzed/2fa-bypass" "$BASE/reports"
{
  /usr/bin/python3 -c 'import requests; print("requests", requests.__version__)'
  /usr/bin/command -v curl
  /usr/bin/ls -l "$BASE/auth" 2>/dev/null | /usr/bin/wc -l
} >> "$BASE/logs/03c-2fa-bypass.log" 2>&1
```

If a tool or the second account is missing, record it, continue with the
single-account checks, and mark the cross-account items `N/A` in `mfa.9`.

## Read first

1. `AGENTS.md`
2. `workspace/<target>/checklist.md` (existing items only; do not overwrite)
3. `workspace/<target>/auth/accounts.tsv` and `auth/<label>.env`
4. `workspace/<target>/analyzed/extracted/routes.txt` and
   `reports/js_audit_summary.md` if present
5. `workspace/<target>/reports/auth-bypass-summary.md` if `03b` already ran

## Output contract

| Path | Contents |
| --- | --- |
| `workspace/<target>/analyzed/2fa-bypass/scope.md` | Program, scope entry, authorization reference, account labels |
| `workspace/<target>/analyzed/2fa-bypass/flow/flow-map.md` | Endpoints and request shapes, field names only |
| `workspace/<target>/analyzed/2fa-bypass/flow/*.headers` | Baseline header dumps, redacted before reporting |
| `workspace/<target>/analyzed/2fa-bypass/flow/flow-checks.tsv` | Direct access, Referer, XFF, version, CORS, and frame checks |
| `workspace/<target>/analyzed/2fa-bypass/flow/client-trust.md` | Tamper and JS-gate notes |
| `workspace/<target>/analyzed/2fa-bypass/probe/otp-matrix.tsv` | Payload edge-case matrix, status/length/hash only |
| `workspace/<target>/analyzed/2fa-bypass/replay/lifecycle.tsv` | Reuse, resend, expiry, parity, and cross-account results |
| `workspace/<target>/analyzed/2fa-bypass/rate/otp-matrix.tsv` | Bounded attempt counts and throttling observations |
| `workspace/<target>/analyzed/2fa-bypass/probe/flow-checks.tsv` | Disable, backup-code, frame, and disclosure checks |
| `workspace/<target>/reports/2fa-bypass-summary.md` | Findings, evidence paths, limitations |
| `workspace/<target>/logs/03c-2fa-bypass.log` | Redacted operational log |
| `workspace/<target>/checklist.md` | Appended `mfa.1`–`mfa.9` items |

Checklist items are prefixed `mfa.` so they never collide with `auth.1`–`auth.4`
(written by `03-login-process`) or `ab.1`–`ab.9` (written by `03b-auth-bypass`).

## Scripts

| Script | Purpose |
| --- | --- |
| `scripts/otp_matrix.py` | Bounded verification payload matrix: null, empty, missing, arrays, duplicate params, type swaps, defaults, optional parallel window |
| `scripts/flow_checks.sh` | Read-only checks: direct access, Referer, `X-Forwarded-For`, older API versions, backup-code CORS, frame headers, bounded resend |

Both scripts are rate-limited, refuse to print codes or cookies, and write results
at mode `0600`. Read `--help` before use. `otp_matrix.py --parallel-codes` and
`--repeat-bad` above 10 require `--confirm-authorized`; `flow_checks.sh` will not
touch a resend endpoint without `--allow-resend`.

## Triage map

Start with the observation you already have; do not run every technique.

| Observation | First technique | Step |
| --- | --- | --- |
| Verify response is `4xx` but a session cookie appears | Server-side success alias | `mfa.3` |
| Post-2FA page loads with a pre-2FA cookie | Flow-state bypass | `mfa.3` |
| Post-2FA page loads with a forged `Referer` | Referer gate | `mfa.3` |
| `success`/`verified` appears in the client response or JS | Response tampering, JS gate | `mfa.3` |
| Verify accepts JSON or form and echoes field names | Payload edge cases | `mfa.4` |
| Code is short and resend is unlimited | Reuse, race, bounded guessing | `mfa.5`, `mfa.6` |
| A and B receive the same code | Cross-account code reuse | `mfa.5` |
| Code from A works on B's challenge | Missing code integrity | `mfa.5` |
| No lockout after several wrong codes | Missing rate limit | `mfa.6` |
| Redirect after success contains an account id | Post-auth id swap | `mfa.3` |
| Pre-2FA cookie is enough for a later step | Cookie/state confusion | `mfa.7` |
| 2FA enable does not revoke other sessions | Stale session survives | `mfa.7` |
| Disable endpoint lacks a CSRF token or password check | Disable flow flaw | `mfa.8` |
| Backup-code endpoint is readable with CORS `*` | Backup-code exposure | `mfa.8` |
| Phone or email is displayed in full on the 2FA page | Information disclosure | `mfa.8` |
| Older `/v1/` route exists | Version downgrade | `mfa.8` |

## Phase steps

### mfa.1 Initialize, confirm scope, load prior evidence

- [ ] `mfa.1` Initialize workspace, confirm authorization, load accounts
  - Normalize `<target>`; reject `/`, `..`, whitespace, and shell metacharacters.
  - Require the workspace to be exactly `workspace/<target>`.
  - Record the program name, scope entry, and authorization/policy reference in
    `scope.md` and the log before sending an active request.
  - Confirm the policy permits authentication-flow testing with your own accounts.
  - Note whether account B exists. Cross-account checks are skipped without it.
  - Append the `mfa.1`–`mfa.9` items only if `mfa.1` is not already present.
  - artifact: `workspace/<target>/analyzed/2fa-bypass/scope.md`
  - log: `workspace/<target>/logs/03c-2fa-bypass.log`

```bash
TARGET="app.example.com"           # replace with the authorized target
BASE_URL="http://app.example.com"  # replace with the in-scope base URL
BASE="workspace/$TARGET"
LOGLINE="$(/usr/bin/date -u +%FT%TZ) phase=03c skill=2fa-bypass target=$TARGET"
/usr/bin/mkdir -p "$BASE/logs" "$BASE/analyzed/2fa-bypass"/{flow,probe,replay,rate} \
  "$BASE/reports"
/usr/bin/printf '%s step=mfa.1 scope=recorded base=%s\n' "$LOGLINE" "$BASE_URL" \
  >> "$BASE/logs/03c-2fa-bypass.log"
```

`scope.md` holds four lines only: program, scope entry, authorization reference,
and account labels. No secrets.

Surfaces to collect from prior evidence, without probing yet:

- login submit, challenge page, verify endpoint, resend endpoint
- disable-2FA endpoint and the settings page that hosts it
- backup-code generation and listing endpoints
- remember-me cookie names and any device-trust parameter
- password reset, email change, and recovery routes
- older API version prefixes seen in JS (`/v1/`, `/api/v1/`)
- testing subdomains found in discovery output

### mfa.2 Map the flow and capture a baseline

Never send a verification loop before one wrong code tells you the shape of the
request.

- [ ] `mfa.2` Capture the challenge, verify, and resend shapes
  - Submit one obviously wrong code and record status, length, redirect, and the
    failure phrase.
  - Record field names only; never log values.
  - Capture `Set-Cookie` names, not values.
  - Scan the send-OTP response and the JS bundle for a leaked code (counts only).
  - Write `flow/flow-map.md` and a header/body baseline in `flow/`.
  - artifact: `workspace/<target>/analyzed/2fa-bypass/flow/flow-map.md`
  - log: `workspace/<target>/logs/03c-2fa-bypass.log`

```bash
OUT="$BASE/analyzed/2fa-bypass/flow"
umask 077
# auth/a.env is shell-safe and provides COOKIE_HEADER from 03-login-process
. "$BASE/auth/a.env"
/usr/bin/curl -s -D "$OUT/verify-bad.headers" -o "$OUT/verify-bad.body" \
  -X POST "$BASE_URL/login/2fa" \
  -H 'Content-Type: application/json' \
  -b "$COOKIE_HEADER" --data '{"otp":"999999"}' \
  >> "$BASE/logs/03c-2fa-bypass.log" 2>&1
```

Read only the shape:

```bash
/usr/bin/head -n 20 "$OUT/verify-bad.headers" | /usr/bin/cut -c1-120
/usr/bin/wc -c "$OUT/verify-bad.body"
/usr/bin/grep -i '^set-cookie:' "$OUT/verify-bad.headers" | /usr/bin/cut -d= -f1
```

Scan the send-OTP response for a leaked code (one request, counts only):

```bash
# replace with the send/resend route observed in the browser
/usr/bin/curl -s -o "$OUT/send-otp.body" -b "$COOKIE_HEADER" \
  -X POST "$BASE_URL/login/2fa/resend" \
  >> "$BASE/logs/03c-2fa-bypass.log" 2>&1
/usr/bin/grep -acE '\b[0-9]{4,8}\b' "$OUT/send-otp.body"
```

What to look for:

- **Failure phrase**: a unique string (`Invalid code`, `Wrong OTP`, `incorrect`).
  If the response is identical for every code, triage manually.
- **Redirect**: `302` to a post-login path is a usable oracle. `302` back to the
  challenge is a failure.
- **Cookie issued at verify**: the session may be granted before the code check.
  Capture the name and test it in `mfa.3`.
- **Field names**: `otp`, `code`, `token`, `verification_code`, `mfa_code`,
  `pin`, `otpCode`, `two_factor_code`. Note aliases the backend accepts.
- **Hidden fields**: anything supplied with the challenge that the client can
  change: `step`, `user_id`, `mode`, `secureLogin`, `trusted`, `remember`,
  `device_id`, `verified`, `mfa_required`, `next`.
- **Leaked code**: a 4–8 digit token in the send-OTP response body or in JS. Count
  matches; do not print them.

Also record whether the app offers TOTP, SMS, email, push, or backup codes, and
whether switching method is a client-supplied parameter. A client-controlled
`"mode"` or `"secureLogin"` flag is a finding candidate for `mfa.3`.

### mfa.3 Client-side trust: tampering, direct access, Referer, JS gate

- [ ] `mfa.3` Test response tampering, direct access, and client-only gates
  - Change `success:false` to `true` and a `4xx` to `200` in your own proxy
    session; record whether the app advances.
  - Request the post-2FA page directly, then with `Referer` set to the challenge.
  - Search JS for the gate: `verified`, `twoFactor`, `secureLogin`, `otpRequired`.
  - If the redirect carries an account id, test the swap with your own A and B
    accounts only.
  - Write `flow/client-trust.md` for tamper and JS-gate results.
  - artifact: `workspace/<target>/analyzed/2fa-bypass/flow/flow-checks.tsv`
  - log: `workspace/<target>/logs/03c-2fa-bypass.log`

#### Response tampering

In Burp, intercept the verify response and edit only the response:

```
"success": false   ->  "success": true
"verified": false  ->  "verified": true
"mfa": false       ->  "mfa": true
```

If the browser then loads the dashboard, the gate is client-side. Confirm it is
real by checking whether a protected API call succeeds — a re-rendered page is not
a bypass.

#### Status-code tampering

Replace a `401`/`403` verify response with `200 OK`. Same rule: only a subsequent
server-authorized action counts.

#### Post-verification redirect id swap

Some flows return `Location: /dashboard?uid=<A>` or set a cookie naming the
account. With accounts A and B both yours, change the id to B after completing A's
2FA. If B's dashboard and data load, the redirect target is trusted. Never do this
with a real user's id.

#### Client-controlled MFA mode

Some apps send the factor mode in the login request. Capture both variants and
compare:

```
"mode": "sms"      ->  "mode": "email"
"secureLogin": true ->  "secureLogin": false
```

If flipping `mode` downgrades to an email factor that is already trusted, or if
`secureLogin:false` skips the challenge, confirm with a protected read. Only do
this with your own account. Record the exact request shape; the flag name is the
finding.

#### Direct request and Referer gate

```bash
/usr/bin/bash skills/03c-2fa-bypass/scripts/flow_checks.sh \
  --base "$BASE_URL" \
  --out "$BASE/analyzed/2fa-bypass/flow" \
  --path /dashboard \
  --cookie-file "$BASE/auth/a.env" \
  --referer /login/2fa \
  >> "$BASE/logs/03c-2fa-bypass.log" 2>&1
```

The script records one row per check: `direct-anon`, `direct-cookie`, `referer`,
and `xff`. A `200` on `referer` with a pre-2FA cookie means the gate trusts the
header.

#### JS gate analysis

Search the bundle collected in Phase 01/02:

```bash
/usr/bin/grep -aE 'secureLogin|twoFactor|otpRequired|mfaVerified|isVerified' \
  "$BASE/raw_js/"*.js 2>/dev/null | /usr/bin/cut -d: -f1 | /usr/bin/sort -u \
  >> "$BASE/logs/03c-2fa-bypass.log"
```

If the decision is a client-side redirect with no server check, one direct request
to the protected route proves it.

### mfa.4 Verification payload edge cases

Run this before any guessing. Each row is one request.

- [ ] `mfa.4` Send the payload edge-case matrix
  - null, empty, missing key, array, array-with-null, bool, number, long, space
  - documented defaults: `0000`, `1234`, `000000`, `111111`
  - duplicate parameter and content-type swap
  - NoSQL object only with `--allow-injection`
  - extra hidden parameters with `--extra`
  - artifact: `workspace/<target>/analyzed/2fa-bypass/probe/otp-matrix.tsv`
  - log: `workspace/<target>/logs/03c-2fa-bypass.log`

```bash
/usr/bin/python3 skills/03c-2fa-bypass/scripts/otp_matrix.py \
  --url "$BASE_URL/login/2fa" \
  --cookie-file "$BASE/auth/a.env" \
  --field otp --format json \
  --candidates 1234,0000,000000,111111 \
  --failure-regex 'Invalid|incorrect|wrong' \
  --out "$BASE/analyzed/2fa-bypass/probe" \
  >> "$BASE/logs/03c-2fa-bypass.log" 2>&1
```

Add the hidden-parameter sweep when `flow-map.md` lists candidates:

```bash
/usr/bin/python3 skills/03c-2fa-bypass/scripts/otp_matrix.py \
  --url "$BASE_URL/login/2fa" \
  --cookie-file "$BASE/auth/a.env" \
  --field otp --format json \
  --extra 'mfa_required=false' --extra 'verified=true' \
  --extra 'step=3' --extra 'secureLogin=false' \
  --out "$BASE/analyzed/2fa-bypass/probe/hidden" \
  >> "$BASE/logs/03c-2fa-bypass.log" 2>&1
```

Read the matrix by delta, not by body:

```bash
/usr/bin/awk -F'\t' 'NR==1 || $3 ~ /success|unknown/ {print $1"\t"$2"\t"$3"\t"$4}' \
  "$BASE/analyzed/2fa-bypass/probe/otp-matrix.tsv" | /usr/bin/column -t
```

Rows to act on:

- **`null`/`empty`/`missing` succeeds** — the check treats absence as valid.
- **`array-candidates` succeeds** — the backend iterates or coerces the array; a
  short numeric space is now enumerable in one request per batch.
- **`bool-true`/`number-zero` succeeds** — loose comparison (`==` in PHP/JS).
- **`array-null` succeeds** — `in_array(null, $codes)` style loose membership.
- **`default` succeeds** — seeded or static code.
- **`nosql-ne` succeeds** — the code is used in a Mongo-style query.
- **`duplicate` succeeds** — parameter pollution; the validator and the consumer
  read different copies.
- **`swap-*` succeeds while the primary does not** — content-type-dependent
  routing or a parser gap.

Record the exact shape that worked. That shape, not the code, is the finding.

### mfa.5 OTP lifecycle: reuse, resend, expiry, parity, cross-account

- [ ] `mfa.5` Test code reuse, resend, expiry, and cross-account binding
  - Reuse a used code once.
  - Resend and check whether older codes stay valid.
  - Hold a code past expiry, then submit it and a null variant.
  - Request A and B in parallel; compare only equality, never the value.
  - Request A, leave it unused, request B, then submit A's code on B.
  - artifact: `workspace/<target>/analyzed/2fa-bypass/replay/lifecycle.tsv`
  - log: `workspace/<target>/logs/03c-2fa-bypass.log`

Store codes in `0600` files; never echo them:

```bash
umask 077
read -r -s -p 'code A: ' CODE_A; printf '%s' "$CODE_A" \
  > "$BASE/analyzed/2fa-bypass/replay/code-a.txt"; unset CODE_A
read -r -s -p 'code B: ' CODE_B; printf '%s' "$CODE_B" \
  > "$BASE/analyzed/2fa-bypass/replay/code-b.txt"; unset CODE_B
```

Request one code for each account near-simultaneously (two sends total):

```bash
. "$BASE/auth/a.env"; COOKIE_A="$COOKIE_HEADER"
. "$BASE/auth/b.env"; COOKIE_B="$COOKIE_HEADER"
/usr/bin/curl -s -o /dev/null -b "$COOKIE_A" -X POST "$BASE_URL/login/2fa/resend" &
/usr/bin/curl -s -o /dev/null -b "$COOKIE_B" -X POST "$BASE_URL/login/2fa/resend" &
wait
```

Submit once each:

```bash
CODE_A="$(/usr/bin/cat "$BASE/analyzed/2fa-bypass/replay/code-a.txt")"
/usr/bin/curl -s -o /dev/null -w '%{http_code}\n' \
  -X POST "$BASE_URL/login/2fa" -H 'Content-Type: application/json' \
  --data "{\"otp\":\"$CODE_A\"}" \
  >> "$BASE/logs/03c-2fa-bypass.log" 2>&1
unset CODE_A
```

Tests and what each result means:

| Test | Result that matters |
| --- | --- |
| Submit the same code twice | Second accepted → reuse |
| Resend 3 times, then submit the first code | First still accepted → no invalidation |
| Wait past the stated TTL, submit | Accepted → expiry not enforced |
| Expired code, send `null` or omit the field | Accepted → expiry falls back to "no check" |
| A and B requested in parallel | Identical code → shared/weak generator |
| A's code on B's challenge | Accepted → no account binding |
| A requests, B requests, then A's code on B | Accepted → codes are global, not per-challenge |
| Used code replayed after a new login | Accepted → token not single-use |
| Used code replayed inside the account | Accepted → reusable token |
| Used code replayed after a long delay | Accepted → TTL or revocation missing |

If the space is small, combine with `mfa.6`: generate a fresh code, try the same
few guesses, repeat. That is "infinite regeneration" and is only viable when the
space is tiny and the policy allows it.

For the parallel A/B check, only compare lengths and a hash:

```bash
/usr/bin/sha256sum "$BASE/analyzed/2fa-bypass/replay/code-a.txt" \
  "$BASE/analyzed/2fa-bypass/replay/code-b.txt" \
  >> "$BASE/logs/03c-2fa-bypass.log" 2>&1
```

Equal hashes mean equal codes. Record the boolean only.

Write one row per test to `replay/lifecycle.tsv`:

```bash
LIFE="$BASE/analyzed/2fa-bypass/replay/lifecycle.tsv"
[ -s "$LIFE" ] || printf 'test\tresult\tstatus\tnote\n' > "$LIFE"
printf 'reuse-after-success\taccepted\t200\tsecond submit of a used code\n' >> "$LIFE"
chmod 600 "$LIFE"
```

Use `accepted`/`rejected`/`error` in `result`. Keep `note` free of code values
and account identifiers.

### mfa.6 Rate limits and race windows

- [ ] `mfa.6` Measure verification and resend throttling within the cap
  - Repeat the wrong code up to 10 times; watch for lockout, delay, or silent cap.
  - Try several wrong codes, then the real one, to detect a "silent" limit.
  - Test the resend endpoint as the alternate path; it may reset the counter.
  - Test a parallel window only with `--confirm-authorized`.
  - artifact: `workspace/<target>/analyzed/2fa-bypass/rate/otp-matrix.tsv`
  - log: `workspace/<target>/logs/03c-2fa-bypass.log`

```bash
/usr/bin/python3 skills/03c-2fa-bypass/scripts/otp_matrix.py \
  --url "$BASE_URL/login/2fa" \
  --cookie-file "$BASE/auth/a.env" \
  --field otp --format json \
  --repeat-bad 10 --rate 1 \
  --failure-regex 'Invalid|incorrect|wrong' \
  --out "$BASE/analyzed/2fa-bypass/rate" \
  >> "$BASE/logs/03c-2fa-bypass.log" 2>&1
```

Interpretation:

- All 10 return the normal failure with no delay → likely no per-session limit.
- Attempt 4 starts returning `429` or a different message → a limit exists at 3.
  Record the threshold; do not exceed it.
- Attempt N returns success on the *bad* code → a different bug.
- Response time grows steadily → throttle, record it.

Parallel window (bounded, policy-gated):

```bash
/usr/bin/python3 skills/03c-2fa-bypass/scripts/otp_matrix.py \
  --url "$BASE_URL/login/2fa" \
  --cookie-file "$BASE/auth/a.env" \
  --field otp --format json \
  --candidates 0000,1234,000000,111111,2222,3333,4444,5555 \
  --parallel-codes 8 --confirm-authorized \
  --failure-regex 'Invalid|incorrect|wrong' \
  --out "$BASE/analyzed/2fa-bypass/rate/parallel" \
  >> "$BASE/logs/03c-2fa-bypass.log" 2>&1
```

Rules for this step:

- Send the same cookie once per attempt. Do not create new sessions to dodge a
  limit; that is evasion, not evidence.
- Stop at 200 attempts total per run. The script enforces the cap.
- If a lockout message appears, stop immediately and record it as a control that
  works.
- Resend is capped at 5 and requires `--allow-resend`; more than that is SMS cost,
  not a finding.
- A `200` rate-limit response that never actually blocks is still a finding; prove
  it with the real code after the limit "triggers".

Variants to record:

| Variant | How to test |
| --- | --- |
| Silent limit | 3 wrong codes, then the real one; a hidden cap shows as a changed message or delay |
| Flow limit, no hard limit | 1 thread, 2s delay, 15 attempts; a flow-level throttle may never persist |
| Resend resets the limit | Hit the limit, resend once, try 3 more; counter reset means the limit is tied to the code, not the account |
| Client-side limit | Disable the counter in the browser and replay; only a server `429` counts |
| In-account limit | Change email, password, or 2FA settings repeatedly inside the session; those actions often skip the login limiter |
| SMS resend cost | 5 sends maximum; record the cost, do not loop |

### mfa.7 Flow and session state

- [ ] `mfa.7` Test flow-state confusion and session invalidation
  - Swap the pre-2FA cookie between your A and B flows.
  - Complete A's 2FA, then continue B's flow in the same session.
  - Enable 2FA and check whether an older session is still valid.
  - Check reset and email-change side effects on 2FA.
  - artifact: `workspace/<target>/analyzed/2fa-bypass/flow/state.md`
  - log: `workspace/<target>/logs/03c-2fa-bypass.log`

#### Flawed verification logic (cookie swap)

If step one sets `account=<user>`, start A's flow, then swap the cookie to B before
the code:

```
POST /login-steps/second
Cookie: account=<B>
otp=<A's valid code>
```

Only with A and B yours. If B's session is issued, the second step trusts the
step-one cookie instead of binding the code to the account.

#### Session permission mixing

1. In one session, start the login flow for A and for B.
2. Complete A's 2FA but do not continue.
3. Continue B's flow in the same session.

If the backend flips a single `mfa_passed` boolean on the session, B's flow may
inherit it. Confirm with a B-only protected read.

#### Pre-2FA sessions survive enrollment

```bash
. "$BASE/auth/a.env"   # provides COOKIE_HEADER
# session 1 already logged in; enable 2FA in session 2
/usr/bin/curl -s -o /dev/null -w 'session1=%{http_code}\n' \
  -b "$COOKIE_HEADER" "$BASE_URL/account" \
  >> "$BASE/logs/03c-2fa-bypass.log" 2>&1
```

A `200` on a protected account page after 2FA was enabled means the old session
was not invalidated. That is a real issue when the session predates enrollment,
not a bypass of a fresh login.

#### Password reset and email change

- Request a reset for A; check whether completing it drops 2FA.
- Complete the reset link twice; a reusable link is a finding.
- Change the account email; check whether 2FA is disabled or the factor moves with
  the old address.
- Check whether an unverified email can enable 2FA (see `mfa.8`).

### mfa.8 Enrollment, disable, backup codes, side channels

- [ ] `mfa.8` Test disable, backup-code, frame, and disclosure paths
  - Disable flow: CSRF token present? password re-checked? code required?
  - Backup-code endpoint: CORS, listing, reuse, same payload matrix.
  - Frame headers on the disable page; local PoC only.
  - 2FA page disclosure: masked phone/email? full number?
  - Remember-me cookie shape; IP trust via `X-Forwarded-For`.
  - Older API versions and testing subdomains with weaker 2FA.
  - artifact: `workspace/<target>/analyzed/2fa-bypass/probe/flow-checks.tsv`
  - log: `workspace/<target>/logs/03c-2fa-bypass.log`

```bash
/usr/bin/bash skills/03c-2fa-bypass/scripts/flow_checks.sh \
  --base "$BASE_URL" \
  --out "$BASE/analyzed/2fa-bypass/probe" \
  --cookie-file "$BASE/auth/a.env" \
  --backup-url /account/backup-codes \
  --frame-path /account/2fa/disable \
  --versions v1 \
  >> "$BASE/logs/03c-2fa-bypass.log" 2>&1
```

Append the disable-flow results to the same TSV:

```bash
CHECKS="$BASE/analyzed/2fa-bypass/probe/flow-checks.tsv"
printf 'disable-no-csrf\tPOST\t/account/2fa/disable\t%s\t-\t-\t0\t0\t-\t-\t0\tcsrf-token-omitted\n' \
  "$DISABLE_STATUS" >> "$CHECKS"
printf 'disable-wrong-password\tPOST\t/account/2fa/disable\t%s\t-\t-\t0\t0\t-\t-\t0\tvalid-code-wrong-password\n' \
  "$DISABLE_WRONG_PW_STATUS" >> "$CHECKS"
chmod 600 "$CHECKS"
```

#### Disable flow

Check, in order:

1. Does the disable request carry a CSRF token? Compare with and without it.
2. Does it ask for the password? Submit a valid code with a wrong password.
3. Does it require a current code at all, or only the session cookie?

A missing CSRF token is a candidate, not a finding: confirm with a local HTML file
that submits to your own account, and record the `SameSite` value of the session
cookie. Never host the PoC and never target a real user.

If disabling succeeds with a wrong password but a valid code, the password check is
absent — record the exact request.

#### Backup codes

Apply the `mfa.4` matrix to the backup-code field. `flow-checks.tsv` already holds
the CORS row from the invocation above. To inspect it manually:

```bash
. "$BASE/auth/a.env"   # provides COOKIE_HEADER
/usr/bin/curl -s -D - -o /dev/null -b "$COOKIE_HEADER" \
  "$BASE_URL/account/backup-codes" \
  | /usr/bin/grep -iE '^access-control-allow-origin|^x-frame-options|^content-security-policy' \
  >> "$BASE/logs/03c-2fa-bypass.log" 2>&1
```

`Access-Control-Allow-Origin: *` or an origin reflection on a code-listing endpoint
is a candidate for credential theft via XSS. Do not exploit the XSS; record the
header and the route. Also check whether another account's backup-code list is
reachable by changing an id in the request; test only with your own A and B
accounts, and stop at the first row returned.

#### Clickjacking on disable

The `frame-headers` row in `flow-checks.tsv` records whether
`X-Frame-Options` or `frame-ancestors` is present. To confirm manually:

```bash
. "$BASE/auth/a.env"   # provides COOKIE_HEADER
/usr/bin/curl -s -D - -o /dev/null -b "$COOKIE_HEADER" \
  "$BASE_URL/account/2fa/disable" \
  | /usr/bin/grep -iE '^x-frame-options|^content-security-policy' \
  >> "$BASE/logs/03c-2fa-bypass.log" 2>&1
```

No `X-Frame-Options` and no `frame-ancestors` means the page can be framed. Build a
local HTML file pointing at your own session, confirm it renders, and stop. Do not
deploy it, and do not attempt a social-engineering chain.

#### Enrollment on an unverified account

1. Register with an address you can read but do not verify.
2. Log in anyway if the app allows it.
3. Enable 2FA before verifying the email.

If the factor is now bound to an unverified identity, the account can be locked or
hijacked through the unverified address. Record the order of operations; it is a
logic finding, not a brute-force one.

#### Disclosure on the 2FA page

Record whether the page shows a full phone number, a full email, a backup email, a
device name, or a masked value. Count only; mask the value in the report
(`+1 555 *** 0199`).

#### Remember-me and IP trust

- Decode the remember-me value. If it is `user:hash` or a predictable counter, it
  is guessable.
- If the cookie is bound to the client IP, test `X-Forwarded-For` with your own IP
  and a loopback value. A change in acceptance is the signal.
- Do not use another person's IP.

#### Version and host variants

- Replace `/v2/` with `/v1/` in the verify route and resend the same wrong code.
  A `200` without a challenge means the old route skips 2FA.
- Check `testing.`/`staging.` hostnames only if the program lists them in scope. An
  out-of-scope host is skipped and recorded.

### mfa.9 Verify outputs, report, stop

- [ ] `mfa.9` Verify artifacts, write the summary, close the phase
  - Confirm every produced artifact exists and is non-zero.
  - Write `reports/2fa-bypass-summary.md` from local artifacts only.
  - Mark `mfa.1`–`mfa.9` `[x]` only when their artifacts exist and are verifiable.
  - If a step does not apply (no backup codes, no second account, no resend), leave
    it `[ ]` and add `N/A: <reason>`.
  - Redact codes, cookies, and personal data; report the shape, not the value.
  - Stop. Do not start another phase.
  - artifact: `workspace/<target>/reports/2fa-bypass-summary.md`
  - log: `workspace/<target>/logs/03c-2fa-bypass.log`

Final checks:

```bash
/usr/bin/find "$BASE/analyzed/2fa-bypass" -type f -size 0 -print
/usr/bin/wc -l "$BASE/analyzed/2fa-bypass/probe/otp-matrix.tsv"
/usr/bin/wc -l "$BASE/analyzed/2fa-bypass/rate/otp-matrix.tsv" 2>/dev/null
/usr/bin/wc -l "$BASE/analyzed/2fa-bypass/probe/flow-checks.tsv" 2>/dev/null
/usr/bin/grep -c '^' "$BASE/logs/03c-2fa-bypass.log"
/usr/bin/stat -c '%a %n' "$BASE/analyzed/2fa-bypass/replay/"code-*.txt 2>/dev/null
```

## Checklist append block

Run once in `mfa.1`. It appends the same items used above, so the reviewer can
verify paths.

```bash
BASE="workspace/app.example.com"
[ -f "$BASE/checklist.md" ] || : > "$BASE/checklist.md"

if ! /usr/bin/grep -q '`mfa.1`' "$BASE/checklist.md"; then
  /usr/bin/printf '%s\n' \
    '' '## 2FA bypass — second-factor verification' \
    '- [ ] `mfa.1` Initialize workspace, confirm authorization, load accounts' \
    '  - artifact: `workspace/<target>/analyzed/2fa-bypass/scope.md`' \
    '  - log: `workspace/<target>/logs/03c-2fa-bypass.log`' \
    '- [ ] `mfa.2` Capture the challenge, verify, and resend shapes' \
    '  - artifact: `workspace/<target>/analyzed/2fa-bypass/flow/flow-map.md`' \
    '  - log: `workspace/<target>/logs/03c-2fa-bypass.log`' \
    '- [ ] `mfa.3` Test response tampering, direct access, and client-only gates' \
    '  - artifact: `workspace/<target>/analyzed/2fa-bypass/flow/flow-checks.tsv`' \
    '  - log: `workspace/<target>/logs/03c-2fa-bypass.log`' \
    '- [ ] `mfa.4` Send the payload edge-case matrix' \
    '  - artifact: `workspace/<target>/analyzed/2fa-bypass/probe/otp-matrix.tsv`' \
    '  - log: `workspace/<target>/logs/03c-2fa-bypass.log`' \
    '- [ ] `mfa.5` Test code reuse, resend, expiry, and cross-account binding' \
    '  - artifact: `workspace/<target>/analyzed/2fa-bypass/replay/lifecycle.tsv`' \
    '  - log: `workspace/<target>/logs/03c-2fa-bypass.log`' \
    '- [ ] `mfa.6` Measure verification and resend throttling within the cap' \
    '  - artifact: `workspace/<target>/analyzed/2fa-bypass/rate/otp-matrix.tsv`' \
    '  - log: `workspace/<target>/logs/03c-2fa-bypass.log`' \
    '- [ ] `mfa.7` Test flow-state confusion and session invalidation' \
    '  - artifact: `workspace/<target>/analyzed/2fa-bypass/flow/state.md`' \
    '  - log: `workspace/<target>/logs/03c-2fa-bypass.log`' \
    '- [ ] `mfa.8` Test disable, backup-code, frame, and disclosure paths' \
    '  - artifact: `workspace/<target>/analyzed/2fa-bypass/probe/flow-checks.tsv`' \
    '  - log: `workspace/<target>/logs/03c-2fa-bypass.log`' \
    '- [ ] `mfa.9` Verify artifacts, write the summary, close the phase' \
    '  - artifact: `workspace/<target>/reports/2fa-bypass-summary.md`' \
    '  - log: `workspace/<target>/logs/03c-2fa-bypass.log`' \
    >> "$BASE/checklist.md"
fi
```

## Reporting

`reports/2fa-bypass-summary.md` must be reproducible from local artifacts:

```markdown
# 2FA Bypass Summary — <target>

- Program: <program name>, scope entry `<host>`
- Authorization: <policy clause or report reference>
- Accounts used: `<label A>`, `<label B>` (created under the program)
- Result: bypass confirmed | not confirmed | partially verified
- Primary technique: <section and step id>
- Evidence: `analyzed/2fa-bypass/<file>` (counts only)

## Confirmed

| # | Check | Request shape | Observed delta | Impact | Confidence |
| --- | --- | --- | --- | --- | --- |
| 1 | <e.g. null code> | `POST /login/2fa {"otp":null}` | 403 → 302 /dashboard | session issued | high |

## Candidates (not confirmed)

- ...

## Codes and sessions

- No code, backup code, cookie, or token values are reproduced here.
- Raw evidence: `analyzed/2fa-bypass/replay/` and `flow/` (mode 0600)

## Data handling

- Accounts accessed: only the two test accounts listed above
- Personal data viewed: none | masked phone/email of own test account

## Limitations

- Out-of-scope hosts skipped: ...
- Controls that blocked the run: lockout, CAPTCHA, SMS limit, ...
- Cross-account items skipped for lack of a second account: ...
```

Do not include OTPs, backup codes, cookies, tokens, phone numbers, or email
addresses. State severity only where the evidence supports it. Submit through the
program's channel and keep the local evidence directory private.

## Failure handling

- Authorization or scope unclear: stop before `mfa.2`, leave items unchecked.
- Only one test account: run single-account steps, mark cross-account checks `N/A`.
- No distinguishable failure indicator: triage the matrix manually by length and
  redirect; record the limitation.
- Lockout or CAPTCHA after a few attempts: stop the loop, record the control as
  working, and do not attempt to defeat it.
- Resend endpoint sends SMS: cap at 5, record the cost limitation, and do not loop.
- Response tampering appears to work but no protected request succeeds: record it
  as a client-side-only observation, not a bypass.
- Confirm a bypass: stop the phase, write the evidence, and report. Do not pivot to
  account takeover of any account you do not own.
- Any non-zero script exit: keep the item unchecked, log the reason, and do not
  fabricate artifacts.

## Limitations

- OTP delivery is out of band: read the code from the disposable mailbox or the
  operator's test device, and store it in a `0600` file.
- SMS, push, and hardware-key factors need operator participation; the skill pauses
  rather than emulating them.
- Guessing is opt-in and capped at 10 `--repeat-bad` requests by default and 200
  with confirmation; it is skipped entirely when the policy forbids automated
  attempts.
- Parallel testing is a race-window check, not a load test; it stays at 8 concurrent
  requests and stops at the first success.
- Response manipulation, CSRF, and clickjacking are verified locally and never
  deployed.
- Findings are only as good as the observed delta. A `200` that re-renders the
  challenge is not a bypass.
