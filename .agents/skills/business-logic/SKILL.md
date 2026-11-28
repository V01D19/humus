---
id: business-logic
name: Business Logic and Race Conditions
description: "Workflow abuse, state-machine gaps, limits and race windows."
aliases: [logic, business-logic, race-condition, race]
triggers: [business logic, logic flaw, race condition, workflow, coupon, payment]
route: logic
---

# Business Logic and Race Conditions

## When to use

Multi-step workflows, payments, coupons, quotas, invitations, refunds or limits.

## Checklist

- [ ] Model the intended state machine and every transition.
- [ ] Test skipping steps, replaying steps and reordering steps.
- [ ] Check negative/zero/overflow values and currency rounding.
- [ ] Test coupon, referral and trial abuse within policy.
- [ ] For races, use a small controlled burst and measure the invariant.
- [ ] Check whether limits are per-account, per-IP or per-tenant.
- [ ] Stop before causing real financial or data damage.

## Signals that raise priority

- Direct financial gain or loss.
- Privilege escalation through workflow state.
- Quota bypass enabling resource exhaustion.
- Cross-tenant state transition.

## False positives

- Intended promotional behavior.
- Limits enforced asynchronously but eventually consistent.
- Race window exists but has no security-relevant invariant.

## Evidence

- State diagram and the exact sequence of requests.
- Before/after balances or counts with timestamps.
- Concurrency proof (number of workers, timing, result).

## Reporting

Describe the invariant that failed, the business impact and the safe reproduction
steps. Never include real customer or financial data.
