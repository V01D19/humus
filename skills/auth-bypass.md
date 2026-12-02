---
id: auth-bypass
name: Authentication Bypass
description: "Login bypass, password reset abuse, MFA/2FA skip, CAPTCHA/OTP bypass, account enumeration, brute-force resistance bypass, token prediction and session bypass."
aliases: [auth-bypass, authbypass, authentication-bypass, login-bypass]
triggers: [auth bypass, authentication bypass, login bypass, password reset bypass, 2fa bypass, mfa bypass, captcha bypass, otp bypass, account enumeration, brute force bypass, token prediction, session bypass]
route: auth
---

# Authentication Bypass

<!-- Authority: AGENTS.md > prioritization.md > this skill. Do not weaken scope, evidence or FP gates. -->
<!-- Tool watchdog applies: any brute-force / hash-cracker / token-predictor > 5 minutes triggers the check below. -->
<!-- OOB uses only the user-provided Collaborator/Interactsh domain. Never self-trigger. -->
<!-- Stop at first proof: bypassed login, reset-token abuse, MFA skip, session bypass. -->
<!-- High-volume brute force, credential stuffing, SMS-budget abuse: bounded only, log every batch. -->
<!-- SQLi login bypass is a hypothesis here; load sql-injection for the deep payload ladder. -->
<!-- Session lifecycle (cookie flags, fixation, refresh) is out of scope for this playbook; record the coverage gap in notes/ and test per AGENTS.md section 5.4. -->

## When to use

Any flow that can grant access without the intended credentials or second factor:

- Login (web, mobile API, legacy `/api/v1/`, SSO)
- Password reset / account recovery
- MFA/2FA verify, disable, backup codes
- CAPTCHA / OTP / email verification
- Registration (duplicate overwrite, enumeration)
- Session issuance (pre-MFA cookie, predictable token)
- Brute-force protection (lockout, IP-based, header-based)

Out of scope for this skill (load the listed skill instead):

- Cookie flags, session fixation, refresh token rotation → coverage gap; test manually per AGENTS.md section 5.4 and record it in `notes/`
- JWT `alg`/`kid`/`jku`/`x5u` forgery → `api-testing` (Phase 2)
- Full 2FA logic matrix → `2fa-bypass`
- SQLi payload ladder → `sql-injection`

## Preconditions

- Scope confirmed by `runtime_preflight.py` with explicit `--scope` patterns.
- Two accounts you control (A and B), ideally in different tenants.
- Baseline request/response for each auth flow (raw, timestamped).
- A decoded sample token (JWT/session/reset) from your own account.
- Stop condition written: first proof of bypass, then stop.
- Tool watchdog armed (see below).

## Tool watchdog (mandatory rule)

Any command running **more than 5 minutes** triggers:

1. Is it producing output? Inspect log, stdout, `ps -o pid,etime,pcpu,pmem,cmd -p <pid>`, `lsof -p <pid>`.
2. Is it stuck? No new lines in 60s, CPU ~0%, network idle.
3. **Ask the user before killing.** Report: elapsed, last output line, suspected cause, exact kill command.
4. On approval: `SIGTERM`, wait 10s, then `SIGKILL`.
5. Record in `notes/session-bootstrap.md`: tool, start UTC, kill UTC, reason, evidence path.

Applies to `hydra`, `burp intruder`, hash crackers, token predictors, custom brute scripts.

## Phase 0 — Bypass surface map

- [ ] Login (web, mobile API, legacy `/api/v1/`, SSO)
- [ ] Password reset (email, SMS, security questions)
- [ ] Email/phone verification
- [ ] MFA/2FA verify, disable, backup codes
- [ ] CAPTCHA / OTP delivery + verification
- [ ] Registration (duplicate overwrite, path overwrite)
- [ ] Session cookie issuance before MFA
- [ ] Lockout / rate-limit behavior

## Phase 1 — Login bypass

### Direct access to post-auth URLs

- [ ] Capture post-auth URL (`/dashboard`, `/settings`).
- [ ] Access without a session; if it loads, is it session-bound?
- [ ] If the URL is guessable, does it leak another user's view?

### SQL injection login bypass (hypothesis)

```text
Username: admin'--
Password: anything

Username: ' OR '1'='1'--
Username: ' OR 1=1--
Username: admin' OR 'a'='a
Username: 1' OR '1'='1'/*
Username: 1 or 1=1
```

- [ ] Test each field separately; only one may be vulnerable.
- [ ] If injectable, load `sql-injection` for the deep payload ladder.
- [ ] Do not exfiltrate data; proof = login to your own test account only.

### Null byte / control char in username

```text
admin%00
admin%0d%0a
admin%09
admin%0C
admin%20
admin%0
```

- [ ] Does the backend truncate or normalize?
- [ ] Only on your own test account.

### Null byte after brute-force block

```text
brute abc@xyz.com → blocked
try abc@xyz.com%00
```

- [ ] One test; if it bypasses, stop and report.

### Unicode normalization impersonation

- [ ] `"ⓢcott"` normalizes to `"scott"`.
- [ ] Homoglyphs for `a`, `d`, `m`, `i`, `n` in `admin`.
- [ ] Only on your own account.

### Long password truncation

- [ ] Register with `"A"*100`.
- [ ] Login with `"A"*72` — bcrypt 72-byte limit → same hash?
- [ ] Login with `"A"*71 + "different"` — if truncation, same hash.

## Phase 2 — Password reset bypass

### Token predictability

- [ ] Request 3 consecutive resets; compare patterns.
- [ ] Timestamp: `token=1691234567890`.
- [ ] Sequential: `token=1001`, `1002`.
- [ ] `md5(email)`.
- [ ] `md5(username+timestamp)`.
- [ ] Short token (4–6 digits) — bounded brute only.

### Token lifecycle

- [ ] Not expiring (48h+).
- [ ] Reuse after successful reset.
- [ ] Not bound to user (A's token resets B).
- [ ] Token in response body.
- [ ] Token in URL → Referer leak to third-party.
- [ ] Cached by CDN/proxy.
- [ ] Logout doesn't invalidate the token.

### Host header injection

```http
POST /forgot-password HTTP/1.1
Host: attacker.com
Content-Type: application/x-www-form-urlencoded

email=victim@target.com
```

- [ ] Check email: does the link point to `attacker.com`?
- [ ] Try `Host: localhost`, `Host: 127.0.0.1`.
- [ ] Use only the user-provided Collaborator.

### Parallel session reset

- [ ] Start reset for A, complete with B's session.
- [ ] If it completes on B, token is not bound to the session.

### Reset after password/email change

- [ ] Request reset for A, don't use it.
- [ ] Log in as A, change password.
- [ ] Use the old reset token — does it still work?
- [ ] Repeat with email change (`a@x.com` → `b@x.com`).

### Verification code in response

- [ ] Check reset response body for the code/token.

### Parameter pollution

```text
email=victim@x.com&email=attacker@x.com
```

- [ ] Observe which wins (first vs last).
- [ ] Proof on your own two accounts only.

### SQLi / IDOR on reset

- [ ] Email field injectable (load `sql-injection`).
- [ ] IDOR on reset-confirmation endpoint.

### Default security questions

- [ ] Guessable answers, no rate limit (single proof).

### Token generation race

- [ ] 5 simultaneous requests → same token?

### Cross-protocol reset

- [ ] Mobile API accepts a token the web rejects (or vice versa).

## Phase 3 — Account enumeration

- [ ] Error message difference ("User not found" vs "Incorrect password").
- [ ] Status code difference.
- [ ] Response time difference (confirm with 5 repeats).
- [ ] Password reset flow ("If this email exists…" vs "Not registered").
- [ ] Registration endpoint ("Email already registered").
- [ ] `X-Forwarded-For` on enumeration tests.

## Phase 4 — Brute-force resistance bypass (bounded)

### Lockout behavior

- [ ] Lockout after N attempts → how long?
- [ ] Does it reset after the window? Try 9 wrong, wait, 9 more.
- [ ] Per-account vs per-IP vs per-tenant.

### Header-based bypass

```text
X-Forwarded-For: 1.1.1.1
X-Forwarded-For: 2.2.2.2
X-Forwarded: <IP>
X-Forwarded-Host: <IP>
X-Client-IP: <IP>
X-Remote-IP: <IP>
X-Remote-Addr: <IP>
X-Host: <IP>
X-Originating-IP: <IP>
X-Real-IP: <IP>
Forwarded: for=1.1.1.1
```

- [ ] One header at a time; log every variant.
- [ ] Duplicate header trick: two `X-Forwarded-For` (one blank, one value).
- [ ] Confirm the header is honored at the app layer.
- [ ] Bounded count only (20–30); stop at first success.

### Cookie rotation

- [ ] Rotate session cookie every N requests; bounded; log every rotation.

### Username cycling vs password cycling

- [ ] Reverse brute: one password against many of your own accounts.
- [ ] Do not run credential stuffing against real users.

## Phase 5 — CAPTCHA / OTP bypass

### Remove / empty

- [ ] Delete the CAPTCHA field.
- [ ] `captcha=` or `captcha=null`.

### Reuse / cross-session

- [ ] Same CAPTCHA value works multiple times.
- [ ] CAPTCHA solved in session A works for session B.

### Validation gaps

- [ ] Client-side only.
- [ ] Response manipulation.
- [ ] Method change (`POST` → `GET`).
- [ ] JSON content-type (switch from form; handler may skip CAPTCHA).
- [ ] Missing server-side validation.

### OTP-specific

- [ ] SMS/email code in response body.
- [ ] Predictable SMS code (sequential, timestamp).
- [ ] No rate limit on code verification (bounded).
- [ ] Code not bound to phone/email (A's code on B).
- [ ] Code doesn't expire.
- [ ] Null byte in phone (`+1234567890%00`).
- [ ] Case sensitivity in email.
- [ ] Space/encoding in identifier (`user@x.com` vs `user@x.com`).
- [ ] Concurrent requests (race verify-before-CAPTCHA, 5 max).
- [ ] Misconfigured reCAPTCHA site key (any domain).
- [ ] OCR bypass — only on CAPTCHA you own; no third-party scraping.
- [ ] Audio CAPTCHA weakness.

## Phase 6 — MFA / 2FA bypass (cross-reference)

<!-- Full matrix in `2fa-bypass`. This phase lists bypass-relevant checks only. -->

### Pre-MFA session cookie

- [ ] After password step, is the session cookie set before MFA?
- [ ] Use the cookie to access `/dashboard` directly.

### Code bypass

- [ ] Null/empty code, `000000`, array-wrap, content-type swap.
- [ ] Response manipulation (`"success":false` → `true`).
- [ ] Status code manipulation (`401` → `200`).
- [ ] Code reuse (same TOTP twice).
- [ ] Bounded brute only (≤30 attempts); no 1M sweeps.

### Lifecycle bypass

- [ ] Enable 2FA doesn't invalidate prior sessions.
- [ ] Disable 2FA without password/OTP.
- [ ] Backup codes reusable / not rate-limited.

### Critical actions

- [ ] Login requires 2FA, but `DELETE /account` or `POST /transfer` doesn't.

## Phase 7 — Registration bypass

### Duplicate registration overwrite

- [ ] Register `abc@gmail.com` / `pass1`.
- [ ] Logout; register `abc@gmail.com` / `pass2`.
- [ ] Try case change `Abc@gmail.com`.
- [ ] If creation succeeds, login with `pass2` → overwrite confirmed.

### Path overwrite via username

- [ ] Register `index.php`, `login.php`, `signup.php`, `admin` (if username used as path `/{username}`).
- [ ] If profile occupies `/index.php`, note as path-overwrite.
- [ ] Only on your own account; do not occupy a live admin path.

### Weak registration

- [ ] Registration over HTTP.
- [ ] Disposable email accepted.
- [ ] Email verification skipped; login allowed before verification.
- [ ] Long password in signup → 500 (DoS signal, bounded; do not repeat).

### Username/email enumeration

- [ ] See Phase 3.

## Phase 8 — Token prediction (bypass-relevant)

### UUID v1

- [ ] MAC leaked via other endpoints?
- [ ] Timestamp = 100ns since 1582-10-15.
- [ ] Tool: `guidtool`.

### MongoDB ObjectId

- [ ] First 4 bytes = Unix timestamp.
- [ ] Counter sequential → adjacent ObjectIds predictable.

### PHP uniqid()

- [ ] `hex(microtime)` → predictable if server time known.

### PHP mt_rand() recovery

- [ ] ~624 outputs → full state recovered.
- [ ] Tool: `openwall/php_mt_seed` (offline, bounded).

### Reset token prediction

- [ ] Tools: `AethliosIK/reset-tolkien`, `sandwich`.
- [ ] Only on your own account; proof = one predicted token for your own reset.

## High-value signals

- Password reset link reusable, non-expiring, or valid for another account.
- Host header injects attacker domain into reset email.
- MFA step skipped via direct URL or pre-MFA session cookie.
- CAPTCHA/OTP accepted after removal, reuse, or cross-session swap.
- Brute-force lockout bypassed via header rotation (bounded proof).
- Enumeration oracle stable across 5 repeats.
- Duplicate registration overwrites an existing account.
- Predictable reset/session token accepted.
- Unicode/null-byte username maps to an existing account.

## Evidence

- Before/after token values (redacted).
- Exact request sequence and timing for race conditions.
- Account state at each step and the impact on the victim account.
- For header bypass: exact header, count of requests, response difference.
- For token prediction: known token, predicted token, server acceptance.
- One-sentence impact statement and stop point.
- Redact cookies, tokens, PII; keep raw locally.

## False positives

- Client-side logout only, while the server token is short-lived by design.
- Self-XSS in the recovery form.
- Enumeration differences that reveal only public usernames.
- Lockout behavior explained by CDN caching.
- Response manipulation that the server does not actually trust (confirm next request).
- Header spoof reflected but ignored by the app.
- Predicted token rejected on a second attempt (coincidence).
- CAPTCHA bypass that only works because the CAPTCHA was disabled for your account.
- Pre-MFA cookie that is not actually authenticated (limited scope only).

## Learning engine hooks (optional, recommended)

- `during_testing` signals: `reset_token_reuse`, `reset_token_predictable`,
  `host_header_reset`, `enumeration_oracle`, `lockout_bypass_header`,
  `mfa_skip_direct_url`, `mfa_code_reuse`, `captcha_removed`,
  `captcha_cross_session`, `otp_not_bound`, `duplicate_registration_overwrite`,
  `unicode_normalization_impersonation`, `bcrypt_truncation`,
  `null_byte_login`, `predictable_reset_token`.
- `after_finding` severity calibrated by `prioritization.md`; non-confirmed capped at P2.

## Promotion & FP gate

- Never promote past `OBSERVATION` without reproducing twice from a clean session.
- Apply the ten-question FP gate in `prioritization.md` (Ten-question FP gate) before any report.
- Stop at the first proof of bypass.
- No high-volume brute force / credential stuffing; bounded sets, logged.
- No SMS-budget abuse.
- No testing against real users; create your own victim account.
- Host header / OOB tests use only the user-provided Collaborator.

## Reporting

Demonstrate bypass with two test accounts. Never test against real users; create
your own victim account. Include the exact request sequence, the token
(redacted), the header used, and the boundary crossed. Recommend: per-user reset
tokens with short TTL, host-header allowlist, session invalidation on password
change/2FA enable, rate limits per account+IP+tenant, MFA enforced on critical
actions, server-side CAPTCHA/OTP validation, and CSPRNG for all tokens.
