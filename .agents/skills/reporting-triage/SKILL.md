---
id: reporting-triage
name: Reporting and Triage
description: "Evidence packaging, severity, reproduction steps and disclosure hygiene."
aliases: [report, reporting, triage, severity]
triggers: [report, reporting, triage, severity, cvss, submission]
route: report
---

# Reporting and Triage

## When to use

A finding is confirmed, or before spending more time on a weak signal.

## Triage gates

1. **Reproducible** — another tester can follow the steps from a clean state.
2. **In scope** — asset and vulnerability class are allowed by the program.
3. **Security impact** — data, integrity, availability or trust boundary crossed.
4. **Minimal proof** — no unnecessary data access or destructive action.
5. **Not a known issue** — check duplicates, prior reports and public disclosures.

## Report structure

- Title: `[Class] in [component] allows [impact]`
- Summary: one paragraph, no jargon.
- Affected asset and role/account used.
- Preconditions and exact reproduction steps.
- Request/response evidence with secrets redacted.
- Impact and realistic attack scenario.
- Severity with CVSS vector and justification.
- Remediation advice.
- Timeline and disclosure constraints.

## Severity guide

- **Critical/P1** — account takeover, RCE, broad sensitive data access.
- **High/P2** — cross-tenant access, auth bypass, stored XSS in admin.
- **Medium/P3** — limited data exposure, self-contained logic abuse.
- **Low/P4** — hardening, information disclosure with little impact.

## Quality checks

- [ ] Every claim has evidence.
- [ ] No customer data, secrets or PII in the report.
- [ ] Steps work with the stated account tier.
- [ ] Impact is not inflated; false-positive analysis is attached.
- [ ] The program's preferred format and language are used.

## After submission

Record the report id, state and feedback in the learning engine. Distil one
lesson into `memory/report-lessons.md` regardless of acceptance.
