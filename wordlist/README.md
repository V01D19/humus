# Scoped Wordlists

Small, reviewable payload lists for authorized testing. Prefer the smallest
payload that proves interpretation or execution. Never paste these into a
production form without a baseline and a control.

| File | Purpose |
| --- | --- |
| `sqli.txt` | differential and blind SQLi probes |
| `xss.txt` | context-aware XSS canaries |
| `ssrf.txt` | loopback/private/metadata URL probes |
| `lfi.txt` | path traversal probes |
| `redirect.txt` | open-redirect probes |
| `headers.txt` | security-header checks |
| `common-params.txt` | parameter discovery names |
| `graphql.txt` | GraphQL introspection and batching probes |

Rules:

- Stop at the first proof of impact.
- Do not use destructive or denial-of-service payloads.
- Respect rate limits and WAF blocks.
- Redact any data returned by a probe.
