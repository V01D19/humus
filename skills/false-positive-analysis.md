---
id: false-positive-analysis
name: False Positive Analysis
description: "Structured disproof of weak findings before they reach a report."
aliases: [false-positive, fp, validation]
triggers: [false positive, validate, reproduce, impact, sanity check]
route: triage
---

# False Positive Analysis

Apply this before promoting any candidate to `confirmed`.

## Disproof checklist

- [ ] Re-run from a clean session and a different network path.
- [ ] Confirm the behavior is caused by the target, not the browser, proxy or cache.
- [ ] Compare against a control request with the payload removed.
- [ ] Verify the affected asset is owned by the program and in scope.
- [ ] Prove the security boundary crossed with two accounts or two tenants.
- [ ] Check whether the response is a generic error, WAF page or SPA shell.
- [ ] Confirm the impact is not already intended behavior.
- [ ] Search the program's known issues and prior reports.

## Common traps

- Reflected payload that never reaches an executable sink.
- 500 errors from malformed input with no data or state change.
- IDOR on a public object or same-tenant object.
- CORS reflection without credentials or sensitive data.
- Timing differences caused by network jitter or caching.
- Upload accepted but re-encoded and served as an attachment.
- SSRF callback from the browser rather than the server.

## Decision

- **Confirmed** — reproducible, in scope, security impact proven.
- **Needs more info** — plausible but missing one gate; record the next test.
- **Rejected** — disproved; record the reason in `FALSE_POSITIVE_DB.md`.
- **Duplicate** — link the original and stop testing.

## Learning

Every rejection teaches something. Add a one-line lesson to
`memory/report-lessons.md` and, when reusable, a pattern to the learning engine.
