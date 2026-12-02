---
id: oauth
name: OAuth 2.0 / OIDC
description: "OAuth 2.0 and OpenID Connect flow abuse: redirect_uri bypass (prefix/@/subdomain/path), state bypass, PKCE downgrade, authorization-code theft/reuse/race, scope escalation, ID token claim abuse, and account-linking chains."
aliases: [oauth, oauth2, oidc, openid-connect, oauth-attacks]
triggers: [oauth, oauth2, oidc, openid connect, redirect_uri, state parameter, pkce, authorization code, account linking, scope escalation]
route: api
---

# OAuth 2.0 / OIDC

<!-- Authority: AGENTS.md > prioritization.md > this skill. Do not weaken scope, evidence or FP gates. -->
<!-- Scope is OAuth/OIDC only. JWT internals → jwt. Session lifecycle → auth-bypass. -->
<!-- Tool watchdog applies: any redirect fuzzer / code-race script > 5 minutes triggers the check below. -->
<!-- OOB uses only the user-provided Collaborator/Interactsh domain. Never self-trigger. -->
<!-- Stop at first proof: stolen code redeemed for a working token, or account takeover proven. -->
<!-- No destructive proofs: test on your own accounts; no real victim account takeover. -->

## When to use

The application uses OAuth 2.0 or OpenID Connect for login (social/SSO) or
authorization (API access, third-party integrations).

Also use when:

- A "Login with Google/GitHub/Facebook/Apple" button exists.
- An `authorize` endpoint and a `token` endpoint exist.
- A `.well-known/openid-configuration` or `.well-known/oauth-authorization-server` is exposed.
- A `redirect_uri`, `state`, or `code_challenge` parameter is present.
- An account-linking or "connect your account" flow exists.

Out of scope (load the listed skill):

- JWT forging/cracking (`alg:none`, `kid`, `jku`) → `jwt`
- Session cookie lifecycle → `auth-bypass`
- Generic login bypass (SQLi, null byte, brute force) → `auth-bypass`

## Preconditions

- Scope confirmed by `runtime_preflight.py` with explicit `--scope` patterns.
- Two accounts you control (A and B) on the target app, plus a test IdP account.
- A domain you control (or Collaborator) for redirect_uri testing — ask the user first (OOB consent rule).
- A browser you control for multi-step flow capture.
- Baseline `authorize` request and callback (raw, timestamped).
- Stop condition written: first stolen code redeemed for a working token, or first account takeover proven, then stop.
- Tool watchdog armed (see below).

## OOB consent rule (mandatory)

If this skill requires a callback domain (redirect_uri testing, code capture):

1. **Ask the user first**, before sending any poisoned redirect.
2. Options: **Burp Collaborator**, **Interactsh**, **user's own domain** (preferred).
3. Record the approved domain in `notes/session-bootstrap.md`.
4. Never self-trigger the domain.
5. Never use a public/shared collaborator without explicit approval.

## Tool watchdog (mandatory rule)

Any command running **more than 5 minutes** triggers:

1. Is it producing output? Inspect log, stdout, `ps -o pid,etime,pcpu,pmem,cmd -p <pid>`, `lsof -p <pid>`.
2. Is it stuck? No new lines in 60s, CPU ~0%, network idle.
3. **Ask the user before killing.** Report: elapsed, last output line, suspected cause, exact kill command.
4. On approval: `SIGTERM`, wait 10s, then `SIGKILL`.
5. Record in `notes/session-bootstrap.md`: tool, start UTC, kill UTC, reason, evidence path.

Applies to redirect fuzzers, code-race scripts, scope-escalation loops.

## Phase 0 — Map the flow

### Discovery

```bash
curl -s "https://TARGET/.well-known/openid-configuration" | jq .
curl -s "https://TARGET/.well-known/oauth-authorization-server" | jq .
```

Extract: `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `registration_endpoint`, `response_types_supported`, `code_challenge_methods_supported`, `grant_types_supported` [citation:1].

### Capture the authorize request

```text
GET /authorize?
  client_id=APP_CLIENT_ID&
  response_type=code&
  redirect_uri=https://app.com/callback&
  scope=openid+email+profile&
  state=RANDOM_STATE&
  nonce=RANDOM_NONCE&
  code_challenge=CHALLENGE&
  code_challenge_method=S256
```

### Identify the grant type

| Grant | Attack surface |
| --- | --- |
| Authorization Code | redirect_uri, code theft, state, PKCE |
| Implicit | token in fragment, Referer leak |
| PKCE | downgrade, verifier not checked |
| Client Credentials | secret leakage |
| ROPC | 2FA bypass |

## Phase 1 — redirect_uri bypass (highest-impact)

The most common OAuth vulnerability. Any bypass that sends the code to your
domain is a finding.

### Exact-match bypass patterns

The only safe validation is exact string equality. Every other pattern is
bypassable [citation:1].

| Flawed validation | Bypass payload |
| --- | --- |
| Prefix match (`startsWith`) | `https://app.com.evil.tld/callback` |
| Subdomain wildcard | `https://attacker.app.com/callback` |
| `@` userinfo | `https://app.com@attacker.com/callback` |
| Path traversal | `https://app.com/callback/../attacker-page` |
| Trailing dot | `https://app.com./callback` |
| Case mismatch | `https://APP.com/callback` (if app is case-sensitive) |
| Scheme downgrade | `http://app.com/callback` |
| Port omission | `https://app.com:443/callback` |
| Encoded slash | `https://app.com/callback%2f..%2fattacker` |
| Fragment | `https://app.com/callback%23.attacker.com` |
| Query append | `https://app.com/callback?next=https://attacker.com` |
| Open redirect chain | `https://app.com/redirect?url=https://attacker.com` |

- [ ] Test each variant one at a time; log the authorize response (302 vs error).
- [ ] A 302 to your domain = code delivered to you = confirmed.
- [ ] If the IdP returns `invalid redirect_uri`, that variant is rejected.

### Parameter pollution

```text
?redirect_uri=https://app.com/callback&redirect_uri=https://attacker.com
```

- [ ] Which wins (first vs last) at the authorize step vs the token step?

### Scope-based relaxation

- [ ] Some IdPs relax `redirect_uri` validation for certain scopes (`scope=invalid`).

### Mobile / custom scheme

```text
com.app://callback
```

- [ ] Custom schemes are often weakly validated; test on your own device.

## Phase 2 — State parameter (CSRF)

`state` binds the callback to the session that started the flow. Missing or
unvalidated `state` enables login CSRF and account-linking attacks [citation:1].

### Missing state

- [ ] Remove `state` from the authorize request; does the callback still complete?

### State not validated

- [ ] Complete a flow normally, capture the callback with `state=LEGIT`.
- [ ] Replay with `state=ANYTHING`; if accepted → validation broken.

### Account-linking CSRF

- [ ] Attacker starts OAuth flow, captures the callback URL with attacker's code.
- [ ] Send the victim a link to that callback (or auto-redirect).
- [ ] If `state` is not validated → victim's app account is linked to attacker's OAuth identity.
- [ ] Attacker logs in via OAuth → accesses victim's account.

Only test on your own victim-equivalent account (B).

## Phase 3 — PKCE

PKCE binds the code to a `code_verifier`. Test downgrade and enforcement gaps [citation:1].

### Drop PKCE

- [ ] Send `/authorize` without `code_challenge`; if a code is issued, exchange it at `/token` without `code_verifier`.
- [ ] Success → PKCE not enforced.

### Method downgrade

- [ ] Switch `code_challenge_method=S256` → `plain`, set `code_challenge=<known>`, exchange with `code_verifier=<known>`.
- [ ] Success → `plain` accepted (defeats PKCE against interception) [citation:1].

### Verifier not validated

- [ ] Keep S256 challenge, exchange with a wrong/empty `code_verifier`.
- [ ] Success → server never checks the verifier.

### Cross-client / reuse

- [ ] Redeem the code with a different `client_id`.
- [ ] Redeem the same code twice.

`plain` accepted but no interception path exists → informational, not High [citation:1].

## Phase 4 — Authorization code attacks

### Code reuse

- [ ] Capture a valid code, redeem it twice. Second redemption should fail.

### Code not bound to client

- [ ] Capture a code from App A's flow, redeem with App B's `client_id` + `client_secret`.
- [ ] If accepted → audience binding broken.

### Code lifetime

- [ ] Capture code, wait 15+ minutes, redeem. RFC 6749 recommends max 10 minutes.

### Race condition (concurrent redemption)

- [ ] Send 20 simultaneous token requests with the same code.
- [ ] If multiple succeed → non-atomic find-then-delete (CVE-2026-53518 class) [citation:1].

```python
import requests, threading

url = "https://IDP/token"
data = {"grant_type":"authorization_code","code":"CODE","client_id":"APP","client_secret":"SECRET","redirect_uri":"https://app.com/callback"}
results = []
def redeem():
    r = requests.post(url, data=data); results.append(r.json())
threads = [threading.Thread(target=redeem) for _ in range(20)]
for t in threads: t.start()
for t in threads: t.join()
print(sum(1 for r in results if "access_token" in r))
```

- [ ] Bounded to 20; log every result; stop at first duplicate token.

## Phase 5 — Token leakage

### Implicit flow fragment

```text
https://app.com/callback#access_token=TOKEN&token_type=Bearer
```

- [ ] Check if the callback page loads external resources → Referer leak.
- [ ] Check browser history, `postMessage` relay.

### Referer leak

```bash
curl -s "https://app.com/callback?code=test" | grep -oP 'src="https?://[^"]*"' | grep -v "app.com"
```

- [ ] If third-party resources load, the code/token leaks in Referer.

### Token in query (non-fragment)

- [ ] `?access_token=TOKEN` → logged by servers, proxies, analytics.

## Phase 6 — OIDC ID token

- [ ] Decode the ID token (header/payload).
- [ ] Check `alg`, `aud`, `iss`, `email_verified`, `nonce`.
- [ ] For forging attacks (`alg:none`, key confusion) → load `jwt`.

### Email claim abuse

- [ ] Attacker creates an IdP account with victim's email (unverified).
- [ ] Login via OAuth; does the app trust the email claim without `email_verified`?
- [ ] If yes → account takeover.
- [ ] Only on your own test accounts.

### Nonce replay

- [ ] Omit `nonce` from authorize; reuse nonce across sessions.
- [ ] If accepted → replay possible [citation:1].

### Dynamic client registration SSRF

```bash
curl -s -X POST "https://IDP/register" -H "Content-Type: application/json" \
  -d '{"client_name":"Evil","redirect_uris":["https://attacker.com/cb"],"logo_uri":"http://169.254.169.254/latest/meta-data/","jwks_uri":"http://internal:8080/"}'
```

- [ ] If the IdP fetches `logo_uri`/`jwks_uri` → SSRF (cross-ref `ssrf`).

## Phase 7 — Scope escalation

### Token request

- [ ] Authorization granted `scope=read`; request `scope=read+write+admin` at the token endpoint.
- [ ] If the token has expanded scope → escalation [citation:1].

### Refresh token

```bash
curl -s -X POST "https://IDP/token" -d "grant_type=refresh_token&refresh_token=TOKEN&scope=read+write+admin"
```

- [ ] If the server grants broader scope → finding.

### ROPC (2FA bypass)

```bash
curl -s -X POST "https://IDP/token" -d "grant_type=password&username=USER&password=PASS&client_id=APP"
```

- [ ] If token returned → 2FA bypassed entirely.

## Phase 8 — Account takeover chains

### Pre-auth account linking

- [ ] Attacker registers at the app with `victim@example.com` (no verification).
- [ ] Victim clicks "Login with Google" (same email).
- [ ] App links Google identity to the existing account.
- [ ] Attacker has access to victim's linked data.

### OAuth CSRF + linking

- [ ] Attacker initiates "Link GitHub", captures callback with attacker's code.
- [ ] Victim visits attacker's page containing `<img src="https://app.com/callback?code=ATTACKER_CODE">`.
- [ ] Victim's account gets linked to attacker's GitHub.

### Redirect URI + Referer chain

- [ ] Find open redirect on the app: `https://app.com/go?url=https://attacker.com`.
- [ ] Use as `redirect_uri`: `https://IDP/authorize?...&redirect_uri=https://app.com/go?url=https://attacker.com`.
- [ ] IdP validates `app.com`, redirects to app with code.
- [ ] App's open redirect sends victim to `attacker.com` — code in Referer.
- [ ] Attacker redeems code → account takeover.

## High-value signals

- `redirect_uri` bypass delivers the code to your domain (302 to Collaborator).
- `state` missing or unvalidated → account-linking CSRF.
- PKCE not enforced (code exchange succeeds without verifier).
- Code reuse or race produces multiple tokens.
- Scope escalation at token/refresh endpoint.
- ID token email trusted without `email_verified`.
- Nonce replay accepted.
- Dynamic registration SSRF to internal/metadata.

## Evidence

- Full authorize request + callback (raw, redacted).
- Exact `redirect_uri` variant and the 302 Location (Collaborator log excerpt).
- For state/PKCE: the modified request + the token response.
- For code reuse/race: count of successful redemptions + one token (redacted).
- For scope: the granted scope vs the issued scope (decoded token).
- For account linking: both account states and the link event.
- One-sentence impact statement and stop point.
- Redact tokens, codes, PII; keep raw locally.

## False positives

- `redirect_uri` rejected consistently across all variants (exact match works).
- State present and validated; replay rejected.
- PKCE enforced; `/token` returns `invalid_grant` on drop/downgrade [citation:1].
- Code reuse rejected on the second attempt.
- Scope escalation rejected (server issues the authorized scope).
- `email_verified` enforced; unverified email not trusted.
- Nonce replay rejected.
- Dynamic registration SSRF blocked by egress controls.

## Learning engine hooks (optional, recommended)

- `during_testing` signals: `oauth_redirect_bypass`, `oauth_state_missing`,
  `oauth_state_unvalidated`, `oauth_pkce_downgrade`, `oauth_pkce_not_enforced`,
  `oauth_code_reuse`, `oauth_code_race`, `oauth_scope_escalation`,
  `oauth_email_claim_abuse`, `oauth_nonce_replay`, `oauth_account_linking`.
- `after_finding` severity calibrated by `prioritization.md`; non-confirmed capped at P2.

## Promotion & FP gate

- Never promote past `OBSERVATION` without reproducing twice from a clean session.
- Apply the ten-question FP gate in `prioritization.md` §17.3 before any report.
- Stop at the first stolen code redeemed for a working token, or first account takeover proven.
- No destructive proofs: test on your own accounts; no real victim account takeover.
- `redirect_uri` and code-capture tests use only the user-provided Collaborator.
- Code race bounded to 20 requests; log every result.

## Reporting

Describe the flow, the parameter abused (`redirect_uri`, `state`, `code_challenge`,
`code`, `scope`, `nonce`), the exact bypass, and the token/account reached.
Include the authorize request, the callback, the token response (redacted), and
the before/after state. Recommend: exact `redirect_uri` matching (no prefix/wildcard),
session-bound `state`, PKCE S256 enforced for public clients, single-use codes with
short TTL, strict scope enforcement, `email_verified` required, and nonce
validation.
