---
name: recon-target-scoring
description: Score a bug bounty target go/no-go before investing recon time, using a 9-point weighted rubric and five hard-kill signals. Use before starting recon on a new program, or whenever asked whether a target is worth hunting, how to prioritize between several in-scope targets, or whether to drop a target.
---

# Target Scoring — Go / No-Go

Decide whether a target is worth the time *before* running recon on it, not after. A target that scores low rarely gets better with more digging.

## Hard Kill Signals (check these first — any one is an instant skip)

1. Max bounty under $500 — not worth the time investment
2. All recent disclosed reports are N/A or duplicate — other hunters have saturated it
3. Scope is only a static marketing page — no real attack surface
4. Company has fewer than 5 employees and no revenue — unlikely to pay out
5. Program rules explicitly exclude your planned bug class

## Scoring Rubric (only if no hard-kill signal applies)

| Criterion | Points |
|---|---|
| Max bounty ≥ $5K | +2 |
| Large user base (>100K) or handles money | +2 |
| Program launched < 60 days ago | +2 |
| Complex features: API, OAuth, file upload, GraphQL | +1 |
| Recent code/feature changes (GitHub, changelog) | +1 |
| Private program (less competition) | +1 |
| Tech stack you know well | +1 |
| Source code available | +1 |
| Prior disclosed reports to study | +1 |

**Decision thresholds:**

| Score | Decision |
|---|---|
| < 4 | Skip |
| 4–5 | Only if nothing better is available |
| 6–8 | Good — budget 1–3 days |
| ≥ 9 | Excellent — budget up to 1 week |

## How to apply it

1. Read the program page in full first — scope, out-of-scope list, safe harbor statement, accepted impact types, average bounty.
2. Check all five hard-kill signals. If any hits, stop — don't score it.
3. Score the nine criteria. Sum the points.
4. Compare against whatever other in-scope targets are available; the threshold table is relative guidance, not an absolute cutoff when nothing better exists at the 4–5 tier.

## Output

A single score (0–11) plus a go/no-go decision and a time budget. Record it alongside the target so it doesn't need re-scoring on a later session.

## Notes

- Score before running any recon pipeline, not after — the entire point is to avoid spending recon time on a target that was never worth it.
- Re-score periodically: a program's bounty table, scope, and competition level change over time.
