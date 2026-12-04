# Patterns

Reusable, cross-target patterns. The SQLite learning engine is authoritative for
scores; this file is the human-readable companion.

## High-value patterns

| Pattern | Class | Signal | Why it matters |
| --- | --- | --- | --- |
| Tenant id trusted from client | IDOR | `tenant_id` in body | Cross-tenant data access |
| GraphQL node lookup without authz | IDOR | `node(id:)` | Object-level bypass at scale |
| Reset token not bound to user | Auth | token reuse | Account takeover |
| Server fetches user URL | SSRF | callback received | Internal reachability |
| Upload served inline from app origin | Upload | `Content-Type: text/html` | Stored XSS / execution |
| Public bucket with customer exports | Cloud | list permission | Mass data exposure |
| Race on coupon redemption | Logic | duplicate redemption | Financial loss |
| XML parser with DTD enabled | XXE | entity expansion | File read / SSRF |

## Anti-patterns

- Reporting reflected input without an executable sink.
- Treating scanner output as confirmed.
- Testing a host that merely resolves to the target's CDN.
- Using real user data to prove impact.

## Maintenance

Add a pattern only after it has been observed at least twice or is strongly
supported by a processed writeup. Include the class and the signal that should
raise priority.

<!-- BEGIN GENERATED: writeup-patterns -->
## Generated from writeups

| Pattern | Class | Signal | Why it matters |
| --- | --- | --- | --- |
| GET /api/v1/users/{id} (downgraded from POST /api/v2/users/{id}) | idor | Downgrading API version from v2 to v1 bypassed response encryption and changing HTTP method from POST to GET exposed unauthenticated/unauthorized user profile data | Mass enumeration of sequential user IDs to harvest non-public profile attributes or chain with account/privilege workflows |
| Image importer URL field that the backend fetches | ssrf | Use a redirect chain, alternate IP encodings, or a URL parser differential to reach the metadata endpoint. | Reach cloud metadata, obtain temporary credentials, then access storage or control-plane APIs. |
| /account/reset/confirm token parameter | auth | Use the attacker's reset token with the victim's email or user id in the confirmation request. | Account takeover, then session and data access across the victim account. |
| Support ticket body rendered in the agent HTML preview | xss | Use a benign canary that survives sanitization and check the exact preview route for missing CSP. | Agent session compromise, then privileged support or admin actions against other tenants. |
| /api/v1/invoices with client-supplied X-Tenant-Id header | idor | Replace X-Tenant-Id with the victim tenant id while keeping the session token from tenant A. | Enumerate tenant ids, then pivot to export, download, and report endpoints for mass cross-tenant data access. |
<!-- END GENERATED: writeup-patterns -->
