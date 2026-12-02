---
id: 2fa-bypass
name: 2FA and MFA Bypass
description: "Two-factor and multi-factor authentication bypass: logic, flow, token, rate-limit and trust-boundary failures."
aliases: [2fa, mfa, two-factor, otp, totp]
triggers: [2fa, mfa, two factor, two-factor, otp, totp, verification code, second factor, mfa bypass, 2fa bypass]
route: auth
---

# 2FA and MFA Bypass

<!-- Authority: AGENTS.md > prioritization.md > this skill. Do not weaken scope, evidence or FP gates. -->
<!-- This skill extends auth-session-testing; it does not replace it. -->

## When to use

Any login, step-up, or sensitive-action flow that requires a second factor
(OTP, TOTP, SMS, email, push, backup code, or "remember this device").

Also use when:

- A two-step login flow sets an intermediate cookie or token between step 1 and step 2.
- A disable-2FA, reset-2FA, or backup-code endpoint exists.
- A "remember me" or device-trust cookie bypasses the second factor.
- The app exposes multiple API versions or subdomains with login functionality.

## Preconditions

- Two accounts you control (attacker + victim-equivalent), ideally in different tenants.
- A working 2FA enrollment on at least one account you own.
- Captured baseline request/response for each step of the flow (raw, timestamped).
- Scope confirmed by `runtime_preflight.py` with explicit `--scope` patterns.
- Stop condition written down: first successful bypass proof, then stop.
- No brute-force at volume. Rate-limit tests are bounded and logged.

## Step 1 — Map the flow (before any bypass attempt)

- [ ] Identify every step: step 1 (creds), step 2 (OTP), step 3 (post-login).
- [ ] Identify what is set between steps: cookie, JWT, server-side session, signed token, header.
- [ ] Identify the OTP delivery channel (SMS, email, TOTP, push, backup code).
- [ ] Identify the OTP length and alphabet (4/6/8 digits, alphanumeric).
- [ ] Identify where the "2FA passed" state lives (cookie, server boolean, JWT claim).
- [ ] Identify the disable-2FA and backup-code routes.
- [ ] Note every API version and subdomain that exposes login.

## Checklist — flawed verification logic

- [ ] **Cookie swap after step 1**: log in with your creds, swap the intermediate cookie to the victim's username/id before submitting the code.
- [ ] **Session permission mixing**: start login flow for your account and the victim's in the same session; complete 2FA for yours but do not proceed; continue the victim's flow. If the backend just flips a boolean, the victim's 2FA is bypassed.
- [ ] **Missing code-to-account integrity**: request a valid OTP from your account, submit it in the victim's flow. If it passes, code is not bound to the account.
- [ ] **Direct request / referer spoof**: navigate directly to the post-2FA page; if denied, set `Referer` to the 2FA page URL.
- [ ] **Response manipulation**: if the verify response contains `"success":false`, change to `true`; if the status is 4xx, change to `200`. Only a signal if the client (not the server) is the trust boundary — confirm with the next request.
- [ ] **Status-code manipulation**: 401/402 → 200 — same caveat.
- [ ] **Null / empty code**: remove the code field or send `code=` empty.
- [ ] **Default / guessable codes**: `000000`, `0000`, `123456`, `1234`, `111111` — single attempts only.
- [ ] **Blank after expiry**: request OTP, wait until it expires, then submit with code set to null or the parameter deleted.
- [ ] **Array-wrapped code**: `{"code":123456}` → `{"code":[123456]}` — parser behavior.
- [ ] **Array of candidates**: send `{"code":[123456, 654321, ...]}` — if it passes, the server may iterate. Bounded list only, logged as one variant.
- [ ] **Content-type swap**: `application/json` ↔ `application/x-www-form-urlencoded` ↔ `multipart` ↔ `application/xml`.
- [ ] **Hidden parameters**: use Burp "Param Miner" or manual diff on the verify request; check for `verified=true`, `mfa_passed=1`, `step=2` style flags.
- [ ] **Enabling 2FA does not invalidate previous sessions**: log in on two browsers; enable 2FA from session 1; check if session 2 is still valid.
- [ ] **Enable 2FA without verifying email**: sign up with victim's email (you own the flow), log in unverified, enable 2FA.

## Checklist — token / OTP lifecycle

- [ ] **Code reusability**: request a code, use it, re-use the same code.
- [ ] **Multiple codes**: request several codes; do older ones still work?
- [ ] **Long-delay reuse**: request code, wait a long time, re-use it (single attempt, logged).
- [ ] **Two accounts, two OTPs in parallel**: request OTP for A and B at the same time; compare values — are they identical or predictable?
- [ ] **OTP for A unused, OTP for B issued, then A's used**: cross-account token validity.
- [ ] **Resend vs new**: does "resend" re-issue the *same* code and reset the rate-limit counter?
- [ ] **Old OTP validity after resend**: send OTP many times; is the oldest still valid?
- [ ] **Different endpoint for resend**: try `/resend-otp`, `/otp/resend`, `/verify/resend` instead of looping `/send`.
- [ ] **Infinite OTP regeneration**: if the space is small (4 digits) and you can regenerate infinitely, check whether the same few guesses work against each fresh OTP — bounded, logged, stopped at first hit.
- [ ] **Previously-used token reuse**: reuse a token inside the account (e.g., disable-2FA token) to authenticate.

## Checklist — rate limiting (bounded)

<!-- No high-volume brute force. Bounded counts, logged, stop on first success. -->

- [ ] **Send-side rate limit**: send OTP 20–30 times, log the responses, check for caps.
- [ ] **Verify-side rate limit**: submit a small set of wrong codes (e.g., 10–20), log status/timing.
- [ ] **Parallel burst**: a small group in Repeater (not thousands) sent in parallel — check for lockout vs race.
- [ ] **Silent rate limit**: send several wrong codes, then the real one, to confirm a cap exists.
- [ ] **Flow-level limit only**: slow brute force (1 thread + delay) — only if scope explicitly allows; log and stop at first success.
- [ ] **In-account actions**: change email / password inside the account may not be rate-limited even if login is.
- [ ] **Client-side-only rate limit**: check JS for the counter; confirm server-side behavior separately.
- [ ] **No rate limit on resend SMS**: note as **informational only**; do not abuse (SMS-budget abuse is out of scope).

## Checklist — alternate channels and trust

- [ ] **Backup-code abuse**: apply the same null / empty / array / default tests to backup codes.
- [ ] **Password reset disables 2FA**: trigger reset (on your own account, or victim with consent), check side effect.
- [ ] **Email change disables 2FA**: same.
- [ ] **Password not checked when disabling 2FA**: enable, click disable, enter valid OTP + wrong password — does it disable anyway?
- [ ] **"Email" MFA mode bypass**: intercept verify; change `"mode":"sms"` → `"mode":"email"` and `"secureLogin":true` → `false`; forward.
- [ ] **Guessable "remember me" cookie**: check the cookie value for predictability.
- [ ] **IP-bound trust**: spoof `X-Forwarded-For` to victim's IP when trust is IP-based.
- [ ] **Subdomains**: `test.`, `staging.`, `dev.`, `old.` login endpoints — may run older or weaker 2FA.
- [ ] **API version drift**: `/v1/` vs `/v3/` for 2FA enforcement.
- [ ] **Improper access control on backup codes**: CORS misconfig / XSS that lets you pull backup codes.
- [ ] **Information disclosure on 2FA page**: phone number, email, user id leaks.

## Checklist — client-side

- [ ] **JS analysis**: inspect every JS file referenced by the 2FA flow for the verify logic, hidden fields, and bypass hints.
- [ ] **OTP leaked in response**: capture the send-OTP request; check the response body and headers.
- [ ] **CSRF on disable-2FA**: can disable be triggered cross-site without a token?
- [ ] **Clickjacking on disable-2FA**: does the disable page allow framing? (Note as a lead, not a finding, until impact is proven.)
- [ ] **Location header after OTP**: after a valid OTP, intercept the response and inspect `Location`; change the id to the victim's.

## High-value signals

- A valid OTP from account A is accepted by account B.
- The intermediate cookie from step 1 is trusted for step 2 without binding to the account.
- The "2FA passed" state is a client-controlled cookie or JWT claim.
- Null/empty/array/default code passes verification.
- Backup codes share the same weaknesses as OTP.
- Enabling 2FA leaves prior sessions fully valid.
- Disabling 2FA does not require the password (or the OTP).
- Rate limiting is client-side only, or flow-level only, or reset by resend.
- An older API version or a test subdomain enforces weaker 2FA.

## Evidence

- Paired raw requests with both sessions (baseline vs modified), UTC timestamps.
- Account/role/tenant context for each side.
- Response diff: status, length, body substring, headers, timing.
- For race/parallel tests: the exact count, thread count, and timing window.
- One-sentence impact statement and the exact boundary crossed.
- Redact cookies, tokens, OTPs, PII; keep raw locally.

## False positives

- Client-side response manipulation that the server does not actually trust (confirm with the next server-side request).
- Default codes accepted only in a lab/demo mode documented by the program.
- 2FA "disabled" by an admin/owner action (intended behavior).
- Timing-only differences with no state change.
- Session invalidation that looks broken only because of client-side caching.
- `X-Forwarded-For` spoof that the edge ignores (confirm at the app layer).

## Learning engine hooks (optional, recommended)

- `during_testing` signal examples: `otp_not_bound_to_account`, `client_trusted_2fa_state`,
  `null_code_accepted`, `array_code_accepted`, `session_not_invalidated_on_2fa`,
  `resend_resets_rate_limit`.
- `after_finding` severity is calibrated in `prioritization.md`; non-confirmed
  states are capped at P2 by the engine.

## Promotion & FP gate

- Never promote past `OBSERVATION` without reproducing twice from a clean session.
- Apply the ten-question FP gate in `prioritization.md` (Ten-question FP gate) before any report.
- Stop at the first successful bypass proof; do not enumerate further.
- Brute force at volume, SMS-budget abuse, and social engineering are **not** acceptable findings.

## Reporting

Describe the flow, the missing check (account binding, state trust, rate limit,
session invalidation, channel enforcement), the affected users, and the data or
action class that crossed the boundary. Include the exact route, step, and
identifier class. Do not enumerate beyond the minimum needed to prove impact.
