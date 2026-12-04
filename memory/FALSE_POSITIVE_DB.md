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

### 2026-12-02 — *.seagate.com session (appended)

| ID | Class | Pattern | Why it was rejected | Lesson | Signature | Hits |
| --- | --- | --- | --- | --- | --- | --- |
| FP-009 | AEM | `/bin/querybuilder.json`, `.infinity.json`, `/crx/de`, `/system/console` on www.seagate.com | Dispatcher closes connection → Cloudflare 520; `..;/` variants → CF 403. Admin surface not reachable externally. | A 520 from an AEM host is a dispatcher deny, not vulnerability. | d68662b9 | 0 |
| FP-010 | Auth | `alg:none` / empty-key / `kid` traversal JWT on myportal `customer_token` | Signature is enforced; every tampered token rendered the anonymous page (3420 B). | Test JWT forgery on a real consumer, not just the store session. | 034a3d12 | 0 |
| FP-011 | IDOR | Bubble Data API `/api/1.1/obj/*` on portal.lyve.seagate.com | All 19 types return `count=0` anonymously; privacy rules enforced on live and `/version-test` API. | Bubble `meta` disclosure is schema-only, not data exposure. | 9be59476 | 0 |
| FP-012 | Open redirect | `mooauth sendAuthorizationRequest?relayState=<external>` | External relayState ignored; flow landed on `/products/`; no external redirect reproduced. | Follow the full SSO chain before claiming open redirect. | 63abab7e | 0 |

| FP-013 | XSS | 120 param/path reflection probes across 15 live *.seagate.com hosts | No unescaped reflection of `<zqx17>` in HTML/JS/JSON contexts; www params trigger CF managed challenge (403) | Escaping + edge WAF make reflected XSS a dead end on this estate without a warm clearance and a server-side sink. | - | 0 |
| FP-014 | Auth | Magento `createPassword` reset token reuse / id swap | Token is bound to customer id and single-use; random token and swapped id return no form | Test binding + reuse before claiming reset-token ATO. | c66b650b | 0 |
| FP-015 | XSS | Stored XSS via Magento customer first name | Server rejects `<>` with "First Name is not valid!" | Name fields are validated; look for free-text sinks instead. | - | 0 |

| FP-016 | IDOR | Magento `/customer/address/edit/id/<foreign>` with a second owned session | Foreign id renders a blank "Add New Address" form; owner sees data; no field of the foreign address is returned | Magento scopes addresses to the session customer; test both directions before claiming. | 292db827 | 0 |
| FP-017 | IDOR | Magento `/sales/order/view/order_id/<n>/` and `/sales/order/history/` with a second owned session | Requests redirect to `/customer/account/`; no order number/items/totals leak | Treat a redirect as a deny; no IDOR without a returned object. | db78cc99 | 0 |

| FP-018 | Subdomain takeover | 9 dangling CNAMEs under `*.seagate.com` (5 ELB/EB NXDOMAIN, Outreach, Nero, ghs.google.com 404, EB NODATA) | No provider allows an unauthenticated third-party claim of the dangling name: AWS ELB/EB are account-bound, Outreach/Nero zones active, `seagate.com` has Google site-verification TXT so ghs is blocked | Dangling DNS ≠ takeover; require an unclaimed AND claimable resource before reporting. | 04a2b8ee | 0 |
