# False Positive Database

A growing record of disproved findings. Check this before promoting a candidate.

## Signature-hash format

Every rejected observation gets a stable response signature so a repeat is
dismissed automatically instead of being re-litigated:

```text
sig = SHA256(status + ":" + body_length + ":" + body_substring)[:8]
body_substring = first 64 characters of the normalized, redacted body
```

```bash
sig=$(printf '%s' "$status:$body_len:$body_substr" | sha256sum | awk '{print substr($1,1,8)}')
grep -qi "$sig" memory/FALSE_POSITIVE_DB.md
```

- On a hit: auto-downgrade to INFORMATIONAL, increment `Hits`, and stop.
- On a miss: run the FP filter, then append a new row if it is a false positive.
- Never delete a signature row; it is training data.

| ID | Class | Pattern | Why it was rejected | Lesson | Signature | Hits |
| --- | --- | --- | --- | --- | --- | --- |
| FP-001 | XSS | Reflected `<script>` in JSON response | Response content type is `application/json`; no browser execution | Always identify the sink context | - | 0 |
| FP-002 | IDOR | Sequential numeric id returned another record | Both accounts belonged to the same tenant | Verify tenant boundary, not just object id | - | 0 |
| FP-003 | SSRF | Callback received after submitting URL | Callback came from the tester's browser, not the server | Correlate source IP and user-agent | - | 0 |
| FP-004 | SQLi | 500 after a single quote | Generic validation error; control request also 500 | Use a control and a stable differential | - | 0 |
| FP-005 | CORS | `Access-Control-Allow-Origin` reflected | `Allow-Credentials` absent and data public | Check credentials and sensitivity | - | 0 |
| FP-006 | Upload | `.php` extension accepted | File re-encoded and served as attachment from CDN | Verify storage and execution context | - | 0 |
| FP-007 | Subdomain | Wildcard DNS resolved random labels | Wildcard record, not a real host | Resolve multiple random labels | - | 0 |
| FP-008 | Open redirect | `next=` accepted a full URL | Server ignored it and redirected to `/` | Follow the redirect and inspect Location | - | 0 |

## Findings Strength Verification

Before a CONFIRMED finding becomes REPORTABLE, answer all five. Any failure
returns the finding to the missing gate; never write around it.

- [ ] **Real impact:** the finding crosses a security boundary with concrete,
      explainable harm (data, access, privilege, money, or platform integrity).
- [ ] **Exploitability:** a realistic attacker can execute it with the access,
      interaction, and timing available.
- [ ] **Leverageability:** it scales or generalizes beyond a single object,
      account, or one-off action.
- [ ] **Proof quality:** raw HTTP proof is reproducible, complete, and paired
      with a control request.
- [ ] **Cross-context:** confirmed in 2+ accounts, roles, tenants, or
      representative contexts.

## How to add an entry

1. Use the next sequential id.
2. State the observed pattern, not the target name.
3. Record the disproof, not just "not vulnerable".
4. Compute the signature hash and record it with `Hits: 0`.
5. Add a one-line lesson that generalizes.

## Review cadence

Re-read this file before each triage. If a pattern recurs, promote it to
`patterns.md` and consider a scoring penalty in the learning engine.
