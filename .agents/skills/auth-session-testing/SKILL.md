---
id: auth-session-testing
name: Authentication and Session Testing
description: "Login, session, token, MFA and account-recovery weaknesses."
aliases: [auth, session, jwt, oauth, sso]
triggers: [auth, authentication, session, jwt, oauth, sso, login, mfa]
route: auth
---

# Authentication and Session Testing

## When to use

Login, registration, recovery, MFA, token refresh, SSO and logout flows.

## Checklist

- [ ] Test password reset token entropy, expiry, reuse and binding to user.
- [ ] Check whether logout invalidates server-side sessions and refresh tokens.
- [ ] Inspect JWT `alg`, `kid`, expiry, audience and signature enforcement.
- [ ] Test OAuth `state`, `redirect_uri` allow-lists and code reuse.
- [ ] Try MFA bypass via response manipulation, recovery codes and race windows.
- [ ] Check session fixation and cookie `Secure`/`HttpOnly`/`SameSite`.
- [ ] Verify account enumeration through timing and distinct responses.
- [ ] Test concurrent refresh and password-change invalidation.

## High-value signals

- Password reset link reusable or valid for another account.
- JWT accepted with `alg: none` or a swapped key.
- OAuth code exchanged twice or redirected to an unlisted host.
- Session remains valid after logout or password change.

## Evidence

- Before/after token values (redacted).
- Exact request sequence and timing for race conditions.
- Account state at each step and the impact on the victim account.

## False positives

- Client-side logout only, while the server token is short-lived by design.
- Self-XSS in the account recovery form.
- Enumeration differences that reveal only public usernames.

## Reporting

Demonstrate takeover or unauthorized access with two test accounts. Never test
against real users; create your own victim account.
