---
id: business-logic
name: Business Logic and Race Conditions
description: "Workflow abuse, state-machine gaps, price/value manipulation, race windows, coupon/referral abuse, subscription-tier confusion, account/privilege logic and file/upload logic flaws."
aliases: [logic, business-logic, race-condition, race]
triggers: [business logic, logic flaw, race condition, workflow, coupon, payment, price manipulation, state machine, subscription, refund, referral, tier confusion]
route: logic
---

# Business Logic and Race Conditions

<!-- Authority: AGENTS.md > prioritization.md > this skill. Do not weaken scope, evidence or FP gates. -->
<!-- Tool watchdog applies: any race group / Turbo Intruder / batch sender > 5 minutes triggers the check below. -->
<!-- Stop at first proof: financial gain, state-machine bypass, quota bypass, or cross-tenant transition. -->
<!-- No destructive proofs: no real money movement, no real customer data, no DoS, no zip bomb. -->
<!-- Price manipulation uses your own cart/account. Real-amount proofs only with explicit approval. -->

## When to use

Multi-step workflows, payments, coupons, quotas, invitations, refunds, subscriptions,
uploads, tier gating, or any endpoint where a limit or state transition is enforced.

Also use when:

- A cart, order, checkout, refund, or top-up exists.
- A coupon, referral, trial, or first-order discount exists.
- A multi-step wizard (registration, KYC, real-name, onboarding) exists.
- A subscription tier gates features.
- A limit (daily transfer, usage quota, claim-once) exists.
- A file upload with storage paths or converters exists.

## Preconditions

- Scope confirmed by `runtime_preflight.py` with explicit `--scope` patterns.
- Two accounts you control (A and B), ideally in different tenants.
- Baseline request/response for each step of the workflow (raw, timestamped).
- A test cart / test account with a zero or minimal-value item.
- Stop condition written: first proof of financial gain, state bypass, quota
  bypass, or cross-tenant transition, then stop.
- Tool watchdog armed (see below).

## Tool watchdog (mandatory rule)

Any command running **more than 5 minutes** triggers:

1. Is it producing output? Inspect log, stdout, `ps -o pid,etime,pcpu,pmem,cmd -p <pid>`, `lsof -p <pid>`.
2. Is it stuck? No new lines in 60s, CPU ~0%, network idle.
3. **Ask the user before killing.** Report: elapsed, last output line, suspected cause, exact kill command.
4. On approval: `SIGTERM`, wait 10s, then `SIGKILL`.
5. Record in `notes/session-bootstrap.md`: tool, start UTC, kill UTC, reason, evidence path.

Applies to race groups, Turbo Intruder, batch senders, `ffuf` on checkout routes.

## Phase 0 — Business modeling (before any request)

For each business process:

- [ ] Map the **intended** flow (happy path) from UI + docs.
- [ ] Draw the state machine: states, transitions, guards, actors, invariants.
- [ ] List every request in the flow (URL, method, body, headers, cookies).
- [ ] Identify which fields are **trusted by the server** (price, status, role, tier, quantity).
- [ ] Identify which limits exist (per-account, per-IP, per-tenant, per-item).
- [ ] Write the invariants that must always hold (e.g., `paid >= price`, `claimed_at == null`).

Then ask the 7 questions, in order:

1. What if I skip step N?
2. What if I send negative / zero / MAX values?
3. What if I repeat this step twice? (idempotency)
4. What if I do A then B instead of B then A?
5. What if two users do this simultaneously?
6. Can I modify the "trusted" status fields?
7. What is the financial/resource impact?

## Phase 1 — Price and value manipulation

<!-- Use a test cart. Do not complete a real charge on a production system. -->
<!-- Stop at the first accepted negative / fractional / overflow value that changes the total. -->

### 1.1 Sign and magnitude

- [ ] Change price to another value: `100 → 50`.
- [ ] Negative price: `100 → -100`.
- [ ] Add a negative value: `100 + (-120)`.
- [ ] Multiply by a fraction: `100 → 0.5*100`.
- [ ] Quantity negative: `quantity: -1`, `-5`, `-100`.
- [ ] Quantity zero: `quantity: 0`.
- [ ] Quantity fractional: `quantity: 0.02`, `0.01` (`skuQty`, `FoodNum`).
- [ ] Quantity huge: `quantity: 2147483648` (INT_MAX+1).
- [ ] Price huge: `price: 9999999999999`.

### 1.2 Rounding and precision

- [ ] Item price `$0.001`, order 1000 → total rounds down to `$0.00`.
- [ ] Top-up `¥0.019` → gateway charges `¥0.01`, wallet credits `¥0.02`.
- [ ] Currency code swap (`CNY → JPY` at same numeric value).
- [ ] Currency exchange rate lag (deposit currency A, withdraw after rate change).

### 1.3 Field presence and coercion

- [ ] Drop a required field (`prizeIdList: []`) → server falls back to `free`.
- [ ] Omit `payment_status` → server treats as unpaid (or as paid).
- [ ] Add unexpected fields (HPP / mass assignment).

### 1.4 Payment and shipping tampering

- [ ] `amount`, `discount`, `shipping_fee`, `tax`, `gateway`, `return_url`, `merchant_id`, `receiver_account`.
- [ ] Negative shipping fee (`shipping_fee: -500`).
- [ ] Signature / `sign` field dropped or stale.
- [ ] Payment callback forgery (`status=paid` posted to internal callback).
- [ ] Replay a paid request → multiple shipments or credits.
- [ ] Refund without returning the item.
- [ ] VIP duration tampering (`days=999`, `months=120`, `period=-1`).

> Coordinate before any overflow / real-amount test; payment services can crash.

## Phase 2 — Race conditions

<!-- Bounded burst only (≤30 parallel requests). Log every result. -->
<!-- Stop at first successful double-spend / double-redeem. -->

### 2.1 Classic double-spend

- [ ] `POST /api/use-coupon` × 20 parallel.
- [ ] `POST /api/redeem-gift` × 20 parallel.
- [ ] `POST /api/withdraw-funds` × 20 parallel.
- [ ] Check-and-update is non-atomic → both succeed.

### 2.2 Tools

- [ ] Burp Repeater "Send group in parallel" (2023+).
- [ ] Turbo Intruder (gate pattern):

```python
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=30,
                           requestsPerConnection=10,
                           pipeline=False)
    for i in range(30):
        engine.queue(target.req, target.baseInput, gate='race1')
    engine.openGate('race1')
```

- [ ] Bounded: 30 is the ceiling for a first proof.

### 2.3 Rate-limit race

- [ ] Per-phone SMS limit bypassed by high concurrency (real SMS-bombing case).
- [ ] Counter increment non-atomic vs. read.

### 2.4 Multi-device / multi-tab

- [ ] First-month-only discount: open pay sheet on A, B, C before any payment; complete in sequence.
- [ ] "补差价" upgrade: concurrent top-ups duplicate duration.
- [ ] Concurrent subscription renewal stacking.

### 2.5 Registration / reset / verification races

- [ ] Same email registration × 2 → two accounts, data isolation broken.
- [ ] Password reset token reuse across parallel requests.
- [ ] Email verification race → multiple verified emails.

### 2.6 Claim-once / first-order

- [ ] `POST /claim` × 10 parallel → all pass the "already claimed?" check.

## Phase 3 — Workflow / step-skip bypass

<!-- Map the intended state machine first. Then test each skip. -->
<!-- No real charge. No destructive state transition (delete, refund) on production. -->

### 3.1 Payment flow bypass

- [ ] Skip to order confirmation: `POST /api/orders/confirm {"payment_status":"paid"}`.
- [ ] Does server trust client-sent `payment_status`?
- [ ] Shipping without payment: 100% discount code → $0 order placed → item ships.

### 3.2 Multi-step verification skip

- [ ] Reset password flow: hit `POST /reset/password` directly with `token: "invalid"`.
- [ ] Old/expired token from previous flow still accepted.
- [ ] Registration final-step direct POST without email verify.

### 3.3 2FA step skip (cross-ref auth-bypass)

- [ ] Direct `/dashboard` access after password step.
- [ ] Session created before 2FA completion.

### 3.4 Filter / path truncation (Java servlet example)

- [ ] Path traversal: `/FilterDemo/../../index.jsp` → 200.
- [ ] Semicolon: `/;/admin/doLogin.action` → 200.
- [ ] Check the app's filter uses `getRequestURI()` vs `getServletPath()`.

### 3.5 Replay-to-reset (real-name verification)

- [ ] Submit with intentionally wrong `cardNumber` → server returns success but state "rejected".
- [ ] Does UI reopen the editor? If yes, resubmit with another identity.

### 3.6 State-field tampering

- [ ] `order.status = "refunded"` on a pending order.
- [ ] `order.status = "shipped"` without shipping.
- [ ] `transaction_id` reuse for a second purchase.
- [ ] Limit count manipulation: transfer $999, cancel, transfer $999 again (limit not updated on cancel).
- [ ] Parallel transfers (race on limit check).
- [ ] Different payment types not sharing the limit counter.

## Phase 4 — Coupon, referral, trial abuse

<!-- Within program policy. No coupon farming against real inventory. -->

- [ ] Apply the same coupon twice.
- [ ] Race: same coupon on two accounts in parallel.
- [ ] Stack coupons via HPP / mass assignment (`couponid[0]`, `couponid[1]`).
- [ ] Apply coupon to non-discounted items by tampering with server-side request.
- [ ] Remove item, keep discount, add different item.
- [ ] Fixed-dollar coupon on variable-price item: $5 off $3 item → -$2 credit.
- [ ] Referral loop: A→B→C→A… with throwaway emails.
- [ ] Trial limits: cancel subscription, feature still usable.
- [ ] Pay for premium, cancel, refund, feature still usable.

## Phase 5 — Account / privilege logic

### 5.1 Email verification bypass

- [ ] Register with email A (verified), change to B (unverified) — is B usable without re-verify?
- [ ] Change to victim's email → claim account.

### 5.2 Password reset token binding

- [ ] Request reset for A, change email, reuse old token.
- [ ] Token reused after password change.

### 5.3 OAuth account linking

- [ ] Register with victim's email.
- [ ] Link Google/GitHub.
- [ ] Victim logs in via OAuth → server merges by email → takeover.

### 5.4 Cookie replacement (horizontal / vertical)

- [ ] Capture admin cookie, capture user request to the same endpoint, swap cookie.
- [ ] `/oa/emp/list` returns 302 without cookie, 200 with any cookie (only checks "logged in").

### 5.5 RBAC residue

- [ ] UI says permission revoked, API still works.
- [ ] `SELECT menu_id, COUNT(*) FROM sys_menu GROUP BY menu_id, role_id HAVING COUNT(*) > 1`.

### 5.6 Predictable reset token (weak PRNG)

- [ ] PHP `rand()` on Windows (`RAND_MAX=32768`) → `md5(rand())` keyspace precomputable.
- [ ] Iterate dictionary against `/resetpassword.php?id=<hash>` (only for your account).
- [ ] `mt_rand()` without seeding; `Random()` default seed in C#.

## Phase 6 — Subscription / tier confusion

- [ ] Sign up for paid trial → enable feature → downgrade → feature still enabled?
- [ ] Premium endpoint list from JS bundle → call with free token.
- [ ] Direct media URL leak (`.flv`, `.m3u8`, `.mp4`, `videoUrl`, `downloadUrl`, `streamUrl`, `previewPullUrl`).
- [ ] Replay the URL anonymously (curl, VLC, flv.js demo).
- [ ] Resource ID replacement: free course detail → paid course ID (IDOR on premium content).
- [ ] `data-user-id`, `is_premium`, `tier` in HTML/JS state — tamper and reload.

## Phase 7 — API business logic

### 7.1 Object state manipulation

- [ ] `PUT /api/orders/1234 {"status":"refunded"}` (self-refund).
- [ ] `PUT /api/orders/1234 {"status":"shipped"}` (mark as shipped without shipping).

### 7.2 Transaction reuse

- [ ] Complete purchase, reuse `transaction_id` for a second cart.

### 7.3 Limit count manipulation

- [ ] Transfer $999, cancel, transfer $999 again (limit not decremented on cancel).
- [ ] Parallel transfers (race on limit).
- [ ] Different payment types not sharing the limit counter.

### 7.4 No-filter / no-Spring-Security anti-pattern

```bash
find . -name "*.java" -exec grep -l "Filter" {} \;
grep -l "@PreAuthorize\|@Secured" -r .
```

- [ ] Then expect almost every endpoint to be unauthorized; test a sample.
- [ ] Cross-check `SecurityConfig.antMatchers` against controller annotations; mismatches after refactors are common.

### 7.5 Review and rating logic

- [ ] "Verified Reviewer" without purchase.
- [ ] Rating beyond scale (0, 6, negative).
- [ ] Same user multiple ratings (race).
- [ ] Post review as another user.
- [ ] CSRF on review submit (often unprotected).

### 7.6 Cart / wishlist

- [ ] Negative quantity balanced by positive items.
- [ ] Add more than available stock.
- [ ] Move item to another user's cart, delete from another user's cart.

### 7.7 Thread comments

- [ ] Unlimited comments.
- [ ] Race for "one comment per user".
- [ ] Privileged comment ("verified", "staff") via tampering.
- [ ] Post as another user.

## Phase 8 — File / upload business logic

<!-- Cross-ref `file-upload` for the full validation/parser playbook. -->

- [ ] Size limit + compression: 10 MB upload → client compresses → server decompresses → bomb? (DoS — do not run).
- [ ] CSV upload → formula injection (`=SYSTEM("calc")`, `=cmd|'/c calc'!A1`).
- [ ] Avatar upload → converter (ImageMagick, FFmpeg) — hypothesis, non-prod.
- [ ] Storage path prediction: `/uploads/<USER_ID>/<filename>` → overwrite another user's file.

## Phase 9 — Parameter / cookie / header tampering

### 9.1 ACL flags

- [ ] Look for permission-like parameters: `role`, `is_admin`, `level`, `can_x`, `permission`, `acl`.
- [ ] Value fuzz: `1 → 0`, `Y → N`, `admin → user`, `true → false`.
- [ ] JSON / XML / cookie variants.

### 9.2 Predictable values

- [ ] Incrementing IDs in request/response/cookies.
- [ ] Decode base64 `uid`, `role`, `is_admin`.
- [ ] Developer-set cookies (not session) — often contain privilege flags.

### 9.3 LDAP

- [ ] Parameters containing `CN`, `DN`, `ON`, `email`, `username`.
- [ ] Try `*`, `OR`, `AND` filters → logical bypass.

### 9.4 Hidden fields / business constraints

- [ ] Hidden form fields controlling `max_limit`, `transfer_amount`, `fee`.
- [ ] JS-set fields; tamper via proxy.

### 9.5 HPP / mass assignment

- [ ] `couponid=1&couponid=2`
- [ ] `{"role":"admin","tier":"premium"}` on create/update.

### 9.6 Response manipulation

- [ ] `{"success":false}` → `true`; `403` → `200`; `paid:0` → `1`.
- [ ] Confirm the server actually trusts it on the next request (else it's client-only).

### 9.7 Cookie tampering

- [ ] `uid`, `role`, `is_admin`, `tenant` in cookie trusted server-side.
- [ ] Session vs developer cookie: developer cookie often carries privilege flags.

## Phase 10 — Consolidated sweep (per surface)

Mark each item: N/A / NOT-VULN / VULN / RECHECK. Record endpoint + parameter + payload.

### 10.1 Login / Authentication

- [ ] Username enumeration (msg / status / timing).
- [ ] SMS-send enumeration.
- [ ] Brute force without lockout (bounded).
- [ ] Default creds on backend/infra.
- [ ] 2FA bypass via direct URL after password step.
- [ ] Client-trusted `is_login=true`.
- [ ] SSO callback IDOR (`uid` in callback).
- [ ] Biometric liveness bypass (static photo).
- [ ] Open redirect in login/register.
- [ ] Hardware-key replay.

### 10.2 Registration

- [ ] Username/phone/email enumeration.
- [ ] Password strength client-only.
- [ ] Skip multi-step; POST final directly.
- [ ] Verification code not enforced.
- [ ] Code replay.
- [ ] Re-register same username → inherit old data.
- [ ] Anti-fraud bypass (N similar virtual accounts).
- [ ] Missing nonce on submit.

### 10.3 Password Recovery

- [ ] Reset target tampering (`uid`/`email`/`phone`).
- [ ] Predictable token (timestamp, weak hash, short random).
- [ ] Cross-user token reuse.
- [ ] Missing old-password check on logged-in change.
- [ ] Skip code-verify; hit final directly.
- [ ] Token leaked in HTML/JS.
- [ ] No expiry / not invalidated after use.
- [ ] Base64-only "obfuscation".
- [ ] Multi-step token reuse.
- [ ] Old session not revoked after re-bind.

### 10.4 Session / Token

- [ ] Session fixation.
- [ ] Token not bound to user/IP/device.
- [ ] Weak signed token.
- [ ] Stale token accepted.
- [ ] Cookie tampering (`uid`/`role`/`is_admin`).
- [ ] State-machine replay.
- [ ] Missing anti-replay on one-time tokens.
- [ ] Credentials in front-end JS.
- [ ] Privileged session from public session ID.
- [ ] Cross-environment token use.

### 10.5 Payment / Order

- [ ] Amount tampering (`0.01`, `0`, negative, `0.001`).
- [ ] Quantity tampering (`-1`, `0.01`, `1.5`, `999999999`).
- [ ] Integer overflow.
- [ ] Floating-point precision.
- [ ] Currency code swap.
- [ ] Coupon/discount forge.
- [ ] Item ID swap at checkout.
- [ ] Signature bypass.
- [ ] Payment-callback forgery.
- [ ] Replay paid request.
- [ ] Race: oversell / double-spend / double-redeem.
- [ ] Refund without return.
- [ ] VIP duration tampering.
- [ ] Receiver-account redirect.
- [ ] Negative shipping.
- [ ] Concurrent topup-then-refund.
- [ ] Price-rule transition window.
- [ ] Currency rounding micro-arbitrage.
- [ ] Multi-channel inconsistency.

### 10.6 IDOR / Authorization (cross-ref idor-access-control)

- [ ] Horizontal IDOR.
- [ ] Vertical IDOR (role/level).
- [ ] Hidden field tampering.
- [ ] Email/phone re-bind without verifying old.
- [ ] UID vs session-token mismatch.
- [ ] Predictable resource IDs.
- [ ] Resource enumeration.
- [ ] Multi-entry inconsistency.
- [ ] Illegal state transition.
- [ ] Hidden admin endpoint.
- [ ] Cross-role function call.
- [ ] Privilege race.

### 10.7 CAPTCHA / Code (cross-ref auth-bypass)

- [ ] Code in response body.
- [ ] Receiver tampering.
- [ ] Empty/fixed code accepted.
- [ ] Code field dropped.
- [ ] Cross-account reuse.
- [ ] One-time enforcement missing.
- [ ] Brute force 4–6 digit.
- [ ] SMS/email bombing (do not abuse).
- [ ] FE-only success.
- [ ] Code not session-bound.

### 10.8 File Upload (cross-ref file-upload)

- [ ] Content-Type bypass.
- [ ] Extension trick.
- [ ] Filename traversal.
- [ ] Polyglot.
- [ ] Office XML repack.
- [ ] XXE via upload.
- [ ] Backend-only upload.
- [ ] Upload race.
- [ ] Zip bomb (do not run).
- [ ] CSV formula injection.
- [ ] Storage path predictable.
- [ ] Converter CVE (non-prod).

### 10.9 CSRF / SSRF / XXE (cross-ref respective skills)

- [ ] XXE file read / OOB.
- [ ] SSRF via image/webhook/preview.
- [ ] SSRF protocols.
- [ ] Dangerous XML wrappers.
- [ ] Blind injection OOB.
- [ ] CSRF on state-change.
- [ ] Payment/withdrawal CSRF.
- [ ] Login CSRF.
- [ ] JSONP as CSRF read.

## High-value signals

- Direct financial gain or loss (negative price, rounding, currency swap).
- Privilege escalation through workflow state.
- Quota bypass enabling resource exhaustion.
- Cross-tenant state transition.
- Double-spend / double-redeem in a bounded race.
- Server trusts a client-sent status field (`paid`, `refunded`, `is_admin`).
- Tier downgrade leaves premium access enabled.
- Direct media URL served without session.
- RBAC residue (duplicate grants).
- No `Filter` / Spring Security → every endpoint unauthorized.

## Evidence

- State diagram + exact sequence of requests (raw, timestamped).
- Before/after balances or counts.
- Concurrency proof: number of workers, timing, response set.
- For price manipulation: exact cart state, exact payload, exact total.
- For tier confusion: downgrade request + still-accessible endpoint.
- For RBAC residue: SQL query + API call pair.
- One-sentence impact statement and stop point.
- Redact cookies, tokens, PII, customer data; keep raw locally.

## False positives

- Intended promotional behavior documented by the program.
- Limits enforced asynchronously but eventually consistent.
- Race window exists but has no security-relevant invariant.
- Client-only response manipulation the server ignores (confirm next request).
- "Free tier" that is actually the program's design.
- Price manipulation that is silently rejected server-side (check the ledger).
- Tier access after downgrade due to a cache TTL that is documented.
- Direct media URL that still requires signed Referer/IP (test anonymously first).
- RBAC residue that does not actually authorize the API call.

## Learning engine hooks (optional, recommended)

- `during_testing` signals: `negative_price_accepted`, `fractional_quantity`,
  `integer_overflow`, `currency_rounding`, `coupon_stacking`, `coupon_reuse`,
  `referral_loop`, `race_double_spend`, `race_double_claim`,
  `state_skip_payment`, `state_field_trusted`, `tier_downgrade_leak`,
  `direct_media_url`, `rbac_residue`, `no_filter_unauthorized`,
  `response_manipulation_trusted`.
- `after_finding` severity calibrated by `prioritization.md`; non-confirmed capped at P2.

## Promotion & FP gate

- Never promote past `OBSERVATION` without reproducing twice from a clean session.
- Apply the ten-question FP gate in `prioritization.md` (Ten-question FP gate) before any report.
- Stop at the first proof of financial gain, state bypass, quota bypass, or
  cross-tenant transition.
- No destructive proofs: no real money movement, no real customer data, no DoS,
  no zip bomb, no SMS-budget abuse.
- Race groups bounded (≤30 parallel); log every result.
- Price manipulation on your own cart; real-amount proof requires explicit approval.

## Reporting

Describe the invariant that failed, the business impact, and the safe reproduction
steps. Include the state diagram, the exact request sequence, the before/after
values, and the concurrency proof. Never include real customer or financial data.
Recommend: server-side authoritative pricing, idempotency keys, atomic
check-and-update, per-user/tenant/device rate limits, signed short-TTL media
URLs, and no client-trusted status fields.
