---
id: password-reset-token-reuse
slug: password-reset-token-reuse
title: Password reset token reuse across accounts
source: https://example.org/writeups/password-reset-token-reuse
vuln_class: auth
author: Sample Author
published: 2026-01-05
date: 2026-01-05
entry_point: /account/reset/confirm token parameter
precondition: Attacker can request a reset for their own account and obtain a valid token.
trust_boundary: Authentication boundary between two user accounts.
bypass: Use the attacker's reset token with the victim's email or user id in the confirmation request.
proof_method: Two controlled accounts; confirm the token is not bound to the requesting account and take over only the test victim.
fp_trap: Tokens that are single-use, expired, or bound server-side are not vulnerable; same-account reuse is intended.
chain_opportunity: Account takeover, then session and data access across the victim account.
tags: auth, password-reset, account-takeover, token
processed: true
raw_file: password-reset-token-reuse.md
---

# Summary

The password-reset confirmation endpoint accepted a token minted for one
account when the request named a different account. The token was not bound to
the user and was not invalidated after use.

# Validation

Two controlled accounts were used. A reset token from the attacker account was
submitted with the victim test account identifier, and the victim password was
changed. No real user account was touched.

# Impact

An attacker who can obtain a reset token for their own account could take over
another account that they can identify.

Lesson: Bind reset tokens to the user and invalidate them after one use.

Lesson: Prove account takeover with two controlled accounts, never a real user.
