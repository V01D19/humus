---
id: recon-methodology
name: Recon Methodology
description: "Scope validation, target modeling, baseline capture and evidence discipline."
aliases: [recon, methodology, foundation, scope]
triggers: [recon, methodology, scope, mapping, osint, baseline]
route: foundation
---

# Recon Methodology

The foundation playbook. Every session starts here, even when a specialist skill
is already obvious.

## When to use

- At the start of every authorized session.
- Before switching targets, roles or account tiers.
- Whenever scope, ownership or impact is unclear.

## Preconditions

1. Written authorization and an explicit scope list.
2. A recorded root domain and allowed subdomain patterns.
3. `runtime_preflight.py` has passed and created the testing tree.

## Checklist

- [ ] Re-read the program scope and out-of-scope list.
- [ ] Record the exact target, protocol, port and account tier in `notes/`.
- [ ] Capture a baseline request/response for every entry point.
- [ ] Map technologies, frameworks, auth boundaries and data flows.
- [ ] List hypotheses as `candidate` findings; do not call them vulnerabilities.
- [ ] Choose the smallest safe test that can raise or lower each hypothesis.
- [ ] Save raw requests/responses and screenshots before interpreting them.

## Prioritization

Use `prioritization.md`: P1 requires a credible path to sensitive data or
account takeover; P2 requires meaningful integrity or cross-user impact; P3 is
limited impact; P4 is informational. Re-score after every new signal.

## Signals that raise priority

- Authentication or authorization boundary in the path.
- User-controlled data reaching a dangerous sink.
- Multi-tenant object identifiers or privileged workflows.
- Publicly exposed admin, debug or storage surfaces.

## Evidence discipline

- One directory per hypothesis under `evidence/`.
- Redact secrets and third-party data.
- Keep request/response pairs reproducible with the same account state.
- Never modify or delete target data to prove impact.

## Exit criteria

- Surface map exists.
- Hypotheses are scored and routed to specialist skills.
- Open questions and blockers are recorded in `CONTEXT_LEDGER.md`.
