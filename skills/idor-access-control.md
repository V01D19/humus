---
id: idor-access-control
name: IDOR and Access Control
description: "Horizontal, vertical and tenant-boundary authorization failures across objects, roles and routes."
aliases: [idor, bola, access-control, authorization]
triggers: [idor, bola, access control, authorization, object reference, tenant, tenant isolation, horizontal privilege, vertical privilege]
route: idor
---

# IDOR and Access Control

<!-- Authority: AGENTS.md > prioritization.md > this skill. Do not weaken scope, evidence or FP gates. -->

## When to use

Any request that carries an object identifier, tenant id, role field, owner
field, or a route whose behavior depends on the caller's identity.

Also use when:

- An endpoint returns a list, export, or bulk view and the filter is client-controlled.
- A GraphQL `node(id:)`, global ID, or aliased field resolves an object.
- Two API versions of the same resource exist (v1 vs v3) and only one is tested.
- A method, content-type, or path-case change produces a different authorization outcome.

## Preconditions

- Two accounts you control, ideally in different tenants or organizations.
- A known object owned by account A and its exact identifier.
- Recorded baseline request/response for account A (raw, timestamped).
- Scope confirmed by `runtime_preflight.py` with explicit `--scope` patterns.
- Stop condition written down: first sensitive record, then stop.

## Identifier classes (test each, one variable at a time)

- Numeric / auto-increment
- UUID / GUID
- Slug / username-derived
- Base64 / hex / URL-safe encoded
- Hashed (md5/sha1/sha256) — observe pattern across accounts you own; never bruteforce
- Nested (`/orgs/{org}/projects/{proj}/items/{item}`)
- GraphQL global ID / `node(id:)`
- Tenant header / query / body field (`X-Tenant-Id`, `tenant_id`, `org_id`)

## Checklist — boundary matrix

- [ ] **Horizontal**: replay account A's read/update/delete/export with account B's session.
- [ ] **Vertical**: call privileged routes with an unprivileged session; record status + body.
- [ ] **Tenant**: cross-org swap of tenant id in header, query, body, and nested path.
- [ ] **Cross-role**: same object, different role (viewer vs editor vs admin).
- [ ] **Method override**: same path, `GET`/`POST`/`PUT`/`PATCH`/`DELETE`.
- [ ] **Version drift**: `/v1/...` vs `/v3/...` for the same resource.
- [ ] **GraphQL**: `node(id:)`, global ID, and field aliases on the same object.
- [ ] **Bulk / export**: CSV, PDF, ZIP, "export all" — does it leak more than single-object?
- [ ] **Hidden fields**: UI hides `role`/`tenant`/`owner`; API still accepts it (mass assignment).

## Bypass ladder (one variable at a time; log every variant in `notes/tested-variants.md`)

<!-- Aligns with prioritization.md (Bypass ladder). Log blocked variants too, not only successes. -->

- [ ] **HTTP method change** (`GET` → `POST`/`PUT`/`PATCH`/`DELETE`) on the same path.
- [ ] **Parameter name replacement** (`album_id` → `account_id`, `user_id` → `owner_id`). Tip: Burp "Paramalyzer" remembers parameters per host.
- [ ] **Path normalization** (`/users/delete/my_id/../victim_id`, trailing dot, `//`, `%2e%2e`). Non-destructive proof only; never actually delete another account's data.
- [ ] **Content-type swap** (`application/xml` ↔ `application/json`, `text/plain`, multipart).
- [ ] **Encoded ↔ numeric swap** (`?id=90djbk...` ↔ `?id=302`) when the server accepts both.
- [ ] **Missing function-level access** (`/admin` vs `/Admin` vs `/ADMIN`). Classify as **vertical**, not IDOR.
- [ ] **Wildcard parser behavior** (`?id=*`, `?id=%`, `?id=`) — prove it does not return bulk data; stop at first record if it does.
- [ ] **Array wrap** (`{"userid":123}` → `{"userid":[123]}`) — parser behavior test.
- [ ] **Object wrap** (`{"userid":123}` → `{"userid":{"userid":123}}`) — parser behavior test.
- [ ] **JSON duplicate keys** (`{"userid":1234,"userid":2542}`) — last-wins vs first-wins.
- [ ] **HTTP Parameter Pollution** (`?user_id=attacker&user_id=victim` and the reverse).
- [ ] **Added parameter not present by default** (`/messages` → `/messages?user_id=victim_uuid`).
- [ ] **File-type suffix** (`/user_data/2341` → `/user_data/2341.json`, `.xml`, `.config`, `.txt`).
- [ ] **API version downgrade** (`/v3/users_data/1234` → `/v1/users_data/1234`).
- [ ] **GraphQL** `/graphql`, `/graphql.php?query=`, introspection-gated node lookup.

## Common vulnerable surfaces (where to look, not what to destroy)

<!-- Read-only or self-owned proof only. Stop at the first sensitive record. -->

- [ ] Profile image / avatar endpoints (upload, fetch, replace)
- [ ] Account details and settings read/update
- [ ] API key create / list / delete / rotate
- [ ] Comment, message, and notification read paths
- [ ] Price, currency, or plan mutation
- [ ] Delete-account and delete-object flows (test on objects you own)
- [ ] Export, invoice, receipt, and report endpoints
- [ ] Admin / staff preview routes reachable by lower roles

## Tools (only inside authorized scope and rate limits)

<!-- fuzzing-agent WAF gate applies. Never use tools as an excuse for volume. -->

- Burp Suite + Autorize / Paramalyzer
- `ffuf` / `httpx` for route discovery, bounded
- `arjun` / Param Miner for hidden params — record WAF status first
- GraphQL clients (GraphiQL, Altair, `graphql-cop`) for node lookups
- `nuclei` IDOR templates — read them, do not blind-run at volume

## High-value signals

- Account B receives account A's private data (any field).
- Role/tenant fields accepted from the client and trusted server-side.
- GraphQL `node(id:)` lookup ignores authorization.
- Bulk / export endpoint leaks more than the single-object endpoint.
- Method or content-type change flips 401/403 → 200.
- `/v1` returns data that `/v3` correctly denies.
- Array/object-wrapped ID bypasses a scalar-only check.

## Evidence

- Paired raw requests with both sessions (baseline vs modified), UTC timestamps.
- Ownership proof for both accounts (object id → owner).
- Before/after state for writes (non-destructive only).
- Response diff: status, length, body substring, headers, timing, state.
- One-sentence impact statement and the exact boundary that was crossed.
- Redact cookies, tokens, PII, customer data; keep raw locally.

## False positives

- Public objects by design (documented or obviously shared).
- Shared organization data where both accounts belong to the same tenant.
- Cached responses that do not reflect another user's data.
- Behavior reproduced only with the owner's own account (self-XSS / self-IDOR).
- Differences explained by SPA shell, generic error, or timing jitter.
- ID you found via public search but the endpoint enforces authz correctly.

## Learning engine hooks (optional, recommended)

- `during_testing` signal examples: `tenant_boundary`, `cross_account_read`,
  `method_override_success`, `version_drift_read`, `graphql_node_leak`.
- `after_finding` severity is calibrated in `prioritization.md`; non-confirmed
  states are capped at P2 by the engine.

## Promotion & FP gate

- Never promote past `OBSERVATION` without reproducing twice from a clean session.
- Apply the ten-question FP gate in `prioritization.md` (Ten-question FP gate) before any report.
- Stop at the first sensitive record; do not enumerate further.

## Reporting

Describe the object, the missing check, the affected users, and the data class.
Include the exact route, method, and identifier class. State the boundary that
was crossed (horizontal / vertical / tenant). Do not enumerate beyond the
minimum needed to prove impact.
