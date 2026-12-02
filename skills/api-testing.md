---
id: api-testing
name: API and GraphQL Testing
description: "API recon, OpenAPI/schema mining, BOLA/BFLA, mass assignment, hidden parameters, GraphQL introspection/batching, JWT claim trust, header spoofing, JSON parser differentials and separator-based BOLA injection."
aliases: [api, graphql, rest, openapi]
triggers: [api, graphql, rest, openapi, swagger, mutation, introspection, bola, bfla, jwt, bearer, mass assignment, hidden parameters, json parser differential, repeated keys, separator injection]
route: api
---

# API and GraphQL Testing

<!-- Authority: AGENTS.md > prioritization.md > this skill. Do not weaken scope, evidence or FP gates. -->
<!-- Tool watchdog applies: any schema fuzzer / JWT cracker / batch sender > 5 minutes triggers the check below. -->
<!-- OOB uses only the user-provided Collaborator/Interactsh domain. Never self-trigger. -->
<!-- Stop at first proof: cross-account read, hidden-field write, or JWT forge. -->
<!-- JWT forge / jku-x5u OOB / mass-assign admin: explicit approval + non-prod only. -->
<!-- JSON parser differentials: bounded length (<=512 bytes), one variant per request. -->

## When to use

REST, GraphQL, gRPC-web, mobile backend, or any HTTP API is in scope.

Also use when:

- An OpenAPI/Swagger spec, GraphQL endpoint, or API docs exist.
- Bearer tokens, API keys, or JWTs are used.
- Object IDs, nested resources, or role-sensitive routes exist.
- Mobile traffic reveals richer bodies than the web UI.
- Batch, bulk, or export endpoints exist.
- A JSON auth endpoint (login/token/signin) is present and you need to test parser behavior.

## Preconditions

- Scope confirmed by `runtime_preflight.py` with explicit `--scope` patterns.
- Two accounts you control (A and B), ideally in different tenants.
- Baseline request/response for each API flow (raw, timestamped).
- A decoded sample JWT (from your own account) for inspection.
- Stop condition written: first proof of cross-account access, hidden-field
  write, JWT trust bypass, or parser-differential authz bypass, then stop.
- Tool watchdog armed (see below).

## Tool watchdog (mandatory rule)

Any command running **more than 5 minutes** triggers:

1. Is it producing output? Inspect log, stdout, `ps -o pid,etime,pcpu,pmem,cmd -p <pid>`, `lsof -p <pid>`.
2. Is it stuck? No new lines in 60s, CPU ~0%, network idle.
3. **Ask the user before killing.** Report: elapsed, last output line, suspected cause, exact kill command.
4. On approval: `SIGTERM`, wait 10s, then `SIGKILL`.
5. Record in `notes/session-bootstrap.md`: tool, start UTC, kill UTC, reason, evidence path.

Applies to schema fuzzers, `jwt_tool` cracking, batch senders, `ffuf` on API routes.

## Phase 0 — API recon and docs

### Primary goals

- Discover all reachable API entrypoints.
- Extract schemas, optional fields, and role differences.
- Identify old versions, mobile paths, GraphQL endpoints, undocumented parameters.

### JS and client mining

```bash
curl https://target/app.js | grep -oE '(/api|/rest|/graphql)[^"'\'' ]+' | sort -u
```

### Common documentation and schema paths

```text
/swagger.json
/openapi.json
/api-docs
/docs
/.well-known/
/graphql
/gql
```

### Version and product drift

```text
/api/v1/
/api/v2/
/api/mobile/v1/
/legacy/
```

### What to extract from docs

- Optional and undocumented fields
- Admin-only request examples
- Deprecated endpoints that may still be active
- Schema hints like `additionalProperties: true`
- Parameter names tied to filtering, sorting, IDs, roles, tenancy

## Phase 1 — Token triage (JWT / bearer / API key)

Inspect a decoded token from your own account:

- [ ] `alg`, `kid`, `jku`, `x5u`
- [ ] `role`, `org`, `tenant`, `scope`, `privilege` claims
- [ ] Issuer and audience mismatches
- [ ] Reuse of mobile and web tokens across products
- [ ] Expiry (`exp`) and not-before (`nbf`) sanity
- [ ] Signature algorithm family (HS256 vs RS256 vs ES256)
- [ ] Key ID (`kid`) format (path? UUID? DB id?)
- [ ] Remote key fetch (`jku`, `x5u`) present?

## Phase 2 — JWT attack picks (bounded)

| Pattern | First test |
| --- | --- |
| `alg:none` acceptance | unsigned token with trailing dot |
| RS256 → HS256 confusion | sign with public key as HMAC secret |
| `kid` lookup trust | path traversal or injection in `kid` |
| Remote key fetch trust | attacker-controlled `jku` / `x5u` (Collaborator only) |
| Weak secret | offline crack with targeted wordlist (bounded) |
| Claim tampering | change role/org/tenant and resign if secret known |

Rules:

- `alg:none` and RS256→HS256 are hypothesis until the target accepts the forged
  token for a real action.
- Weak secret cracking is bounded: targeted wordlist, no massive brute force.
- `jku`/`x5u` tests use only the user-provided Collaborator; never self-trigger.
- Forged token must be tested against a read-only endpoint first; no destructive
  mutations.

## Phase 3 — Header spoofing and identity signals

Rate-limit and identity bypass families:

```text
X-Forwarded-For: 1.2.3.4
X-Real-IP: 5.6.7.8
Forwarded: for=9.9.9.9
User-Agent rotation
Path case / slash variants (/API/v1 vs /api/v1)
```

- [ ] One header at a time; log every variant.
- [ ] Confirm the header is honored at the app layer (not just the edge).
- [ ] Do not rotate headers to bypass rate limits at volume; bounded only.

## Phase 4 — Authorization core loop (BOLA / BFLA)

```text
1. Create Account A and Account B.
2. As Account A, capture create, read, update, delete flows.
3. Replay with Account B's token.
4. Test sibling endpoints, nested endpoints, and alternate HTTP verbs.
```

### Test surfaces

| Surface | Example |
| --- | --- |
| object read | `/api/v1/orders/123` |
| nested object | `/api/v1/users/1/invoices/9` |
| admin/internal function | `/api/v1/admin/users` |
| update path | `PUT`, `PATCH`, `DELETE` variants |
| hidden JSON fields | `role`, `org`, `verified`, `tier` |
| object IDs in headers/cookies | `X-User-Id`, session, tenant |
| GraphQL args | `user(id: "victim")` |

### What testers miss

- Object IDs in headers, cookies, GraphQL args, and nested objects.
- Alternate methods sharing the same route but weaker authz.
- Parent check present, child resource check missing.
- Admin docs revealing extra writable fields.

## Phase 5 — Mass assignment and hidden fields

Field picks:

```text
role, isAdmin, admin, verified, plan, tier, permissions, org, owner, tenantId
```

- [ ] Send `{"role":"admin"}` on your own account first; observe effect.
- [ ] Only after self-proof, test cross-account write (single record).
- [ ] Check create vs update vs patch paths separately.
- [ ] Check hidden fields in mobile bodies vs web UI.

## Phase 6 — GraphQL first pass

### Introspection

```graphql
query { __typename }
query { __schema { types { name } } }
```

If introspection is restricted:

- [ ] Field suggestions and error-based discovery
- [ ] `__type(name: "User")` probe
- [ ] JS and mobile bundle route extraction

### High-value GraphQL tests

| Theme | Example |
| --- | --- |
| IDOR | `user(id: "victim")` |
| batching | array of login or object fetch operations |
| hidden fields | admin-only fields exposed in type definitions |
| nested authz gaps | related object fields with weaker checks |
| aliases | `a: user(id:"1") b: user(id:"2")` |
| fragments | reuse of fragment on restricted type |
| mutations | `createUser(input:{role:"admin"})` |

### Batching (bounded)

- [ ] Array of login mutations (single request, small count, log every response).
- [ ] Bulk object fetches with varying IDs (bounded, stop at first cross-account hit).
- [ ] Repeated password reset or verification calls in one request (single proof).

## Phase 7 — Hidden parameter discovery

Look for:

- Fields present in admin docs but not public docs
- `additionalProperties` or permissive schemas
- Frontend code using richer request bodies than visible UI controls
- Mobile endpoints carrying role, org, feature-flag, or internal filter fields

Techniques:

- [ ] Diff web vs mobile request bodies.
- [ ] Diff public vs admin docs.
- [ ] Burp "Param Miner" on a single endpoint (bounded).
- [ ] Compare OpenAPI requestBody schema against actual accepted fields.

## Phase 8 — Pagination, filtering, export

- [ ] Pagination: `?limit=`, `?offset=`, `?page=`, `?cursor=`
- [ ] Filtering: `?org=`, `?tenant=`, `?user=`, `?filter=`
- [ ] Sorting: `?sort=`, `?orderBy=` (SQLi/NoSQLi candidate)
- [ ] Export: CSV/PDF/ZIP/JSON — does it leak more than single-object?
- [ ] Bulk: `?ids=1,2,3` — bounded, stop at first cross-account hit.

## Phase 9 — API version and product drift

- [ ] `/v1/` vs `/v3/` for the same resource.
- [ ] `/api/mobile/v1/` vs `/api/v1/` for the same resource.
- [ ] `/legacy/` endpoints still active.
- [ ] Deprecated endpoints with weaker checks.
- [ ] Test subdomains (`test.`, `staging.`, `dev.`) with the same API surface.

## Phase 10 — Error handling and info disclosure

- [ ] Stack traces with internal paths, versions, DB names.
- [ ] Internal identifiers (request IDs, tenant IDs, user IDs).
- [ ] Verbose GraphQL errors with field suggestions.
- [ ] Debug headers (`X-Debug-Token`, `X-Powered-By`).

## Phase 11 — Rate limits (bounded)

- [ ] Per token vs per IP vs per tenant.
- [ ] Silent rate limits: several wrong requests, then a real one.
- [ ] Client-side-only rate limit (check JS for the counter).
- [ ] Header spoof to bypass (Phase 3) — bounded, logged.
- [ ] Batch endpoints with no per-item limit.

## Phase 12 — gRPC-web (if present)

- [ ] Discover `.proto` via JS bundles or docs.
- [ ] Replay with B's token.
- [ ] Test metadata headers for object IDs.

## Phase 13 — JSON malformed & parser-differential tests

<!-- One variant at a time. Bounded length (<=512 bytes) to avoid DoS. -->
<!-- Send on your own account first; cross-account proof is a single record. -->
<!-- Invalid JSON (undefined/yes/no/single quotes) tests parser behavior, not RFC conformance. -->

Target: authentication endpoints (`/login`, `/token`, `/signin`) and any JSON API that parses a body before validating.

Rules:

- Each variant = one request. Log status, body length, error message, time.
- Stop at the first variant that bypasses validation or authz.
- Do not send 10k-character values; 512 bytes is enough to prove a parser differential.
- Content-Type must stay `application/json` unless the test explicitly targets parser confusion.

### 13.1 — Type confusion

- [ ] `{"login":"admin","password":"admin"}` (baseline)
- [ ] `{"login":123,"password":456}` (numbers)
- [ ] `{"login":true,"password":false}` (booleans)
- [ ] `{"login":null,"password":null}` (nulls)
- [ ] `{"login":["admin"],"password":["password"]}` (arrays)
- [ ] `{"login":[["admin"]],"password":[["password"]]}` (nested arrays)
- [ ] `{"login":{"username":"admin"},"password":{"password":"password"}}` (objects)
- [ ] `{"login":{"$oid":"507c7f79bcf86cd7994f6c0e"},"password":"password"}` (Mongo-style)
- [ ] `{"login":["admin",123,true,null,{"u":["admin"]}],"password":["p",123,false,null,{"p":"p"}]}` (mixed)

### 13.2 — Missing / extra / malformed structure

- [ ] `{"login":"admin","password":"admin"` (missing brace)
- [ ] `{"login":"admin","password":"admin",}` (trailing comma)
- [ ] `{"login":, "password":}` (no values)
- [ ] `{"":"","":""}` (empty keys)
- [ ] `{"":"admin","password":"password"}` (empty key + value)
- [ ] `{"login":"admin"}` (missing password)
- [ ] `{"password":"admin"}` (missing login)
- [ ] `{"login":"admin","password":"admin","extra":"extra"}` (extra key)
- [ ] `{"LOGIN":"admin","PASSWORD":"password"}` (case)
- [ ] `{"admin":"login","password":"password"}` (swapped)
- [ ] `{"root":{"username":"admin","password":"admin"}}` (root wrapper)
- [ ] `{"login":"admin","password":"admin"}@@@@@@` (trailing garbage)
- [ ] `{'login':'admin','password':'password'}` (single quotes)
- [ ] `{123:"admin",456:"password"}` (numeric keys)
- [ ] `{"login":yes,"password":no}` (invalid literals)
- [ ] `{"login":undefined,"password":undefined}` (undefined)
- [ ] `{"login":"admin","password":"admin" /* comment */}` (comment)
- [ ] `{"login":"admin","login":"user","password":"password"}` (repeated key — last wins?)
- [ ] `{"login":"admin","password":"password","login":"admin"}` (repeated key — first wins?)

### 13.3 — Repeated keys & duplicate-parameter semantics

- [ ] `{"login":"admin","login":"user","password":"password"}` (login first wins / last wins)
- [ ] `{"login":"user","login":"admin","password":"password"}` (order swap)
- [ ] `{"Account":2222,"Account":3333,"Account":5555}` (triple)
- [ ] `{"Account":[2222,3333,5555]}` (array form)
- [ ] `{"Account":{"Account":3333}}` (object wrap)
- [ ] `{"Account":2222,"Account":[3333]}` (mixed scalar + array)

### 13.4 — Encoding & Unicode

- [ ] `{"login":"\u0061\u0064\u006D\u0069\u006E","password":"\u0070\u0061\u0073\u0073\u0077\u006F\u0072\u0064"}` (unicode escape)
- [ ] `{"login":"admin\u200B","password":"password\u200B"}` (ZWSP)
- [ ] `{"login":"admin\u200D","password":"password\u200D"}` (ZWJ)
- [ ] `{"login":"ad\u0000min","password":"pass\u0000word"}` (null char)
- [ ] `{"login":"admin\0","password":"password\0"}` (null terminator)
- [ ] `{"login":"admin😀","password":"password😀"}` (emoji)
- [ ] `{"login":"admin관리자","password":"password비밀번호"}` (multilingual)
- [ ] `{"login":"ad\\nmin","password":"pa\\ssword"}` (escaped backslash)
- [ ] `{"login":"ad\nmin","password":"pa\nssword"}` (real newline in string)
- [ ] `{"login":"ad\tmin","password":"pa\tssword"}` (real tab)
- [ ] `{"login":"admin\b\f\n\r\t\v\0","password":"p\b\f\n\r\t\v\0"}` (control chars)
- [ ] `{"login":"YWRtaW4=","password":"cGFzc3dvcmQ="}` (base64)

### 13.5 — Payload-flavored values (context tests, not injection proofs)

- [ ] `{"login":"admin' --","password":"password"}` (SQLi)
- [ ] `{"login":"<h1>admin</h1>","password":"ololo-HTML-XSS"}` (HTML)
- [ ] `{"login":"admin<script>alert('hi')</script>","password":"password"}` (script)
- [ ] `{"login":"{\"injection\":\"value\"}","password":"password"}` (JSON-in-string)
- [ ] `{"login":"${USER}","password":"${PASS}"}` (env interpolation)
- [ ] `{"login":"@dm!n","password":"p@ssw0rd#"}` (special chars)
- [ ] `{"login":"admin;","password":"password;"}` (semicolon)
- [ ] ``{"login":"admin","password":"password"}`` (backticks around the value)
- [ ] `{"login":"admin+","password":"password+"}` (plus)
- [ ] `{"login":"admin=","password":"password="}` (equal)
- [ ] `{"login":"admin*","password":"password*"}` (asterisk)
- [ ] `{"login":"admin>1","password":"<password"}` (angle brackets)
- [ ] `{"login":"(admin)","password":"(password)"}` (parens)
- [ ] `{"login":"admin/user","password":"pass/word"}` (slashes)
- [ ] `{"login":"{admin}","password":"{password}"}` (curly braces)
- [ ] `{"login":"[admin]","password":"[password]"}` (square brackets)
- [ ] `{"login":"https://admin.com","password":"https://password.com"}` (URL)
- [ ] `{"login":"admin@admin.com","password":"password@password.com"}` (email)
- [ ] `{"login":"192.0.2.0","password":"203.0.113.0"}` (IP)
- [ ] `{"login":"2023-08-03","password":"2023-08-04"}` (date)
- [ ] `{"login":"0x1234","password":"0x5678"}` (hex string)
- [ ] `{"login":"000123","password":"000456"}` (leading zeros)
- [ ] `{"login":"1e5","password":"1e10"}` (exponential string)
- [ ] `{"login":1e+30,"password":1e+30}` (exponential number)
- [ ] `{"login":-1e+30,"password":-1e+30}` (negative exponential)
- [ ] `{"login":12345678901234567890,"password":12345678901234567890}` (big int)
- [ ] `{"login":1e100,"password":1e100}` (scientific)

Note: "invalid JSON" cases (single quotes, `undefined`, `yes`/`no`, comments, numeric keys, trailing garbage) test the parser and the framework's error handling, not the RFC. Record the error shape — a stack trace here is an info-disclosure signal.

## Phase 14 — BOLA value-injection (separators, encoding, structure)

<!-- Read-only proof first. Cross-account proof is a single record. -->
<!-- Log every variant; the parser's choice is the bug, not the status code alone. -->

Target: endpoints where an ID field is resolved server-side (`Account`, `user_id`, `org`, `tenant`, `email`, `group`).

Baseline (yours):

```http
GET /api/v1/account/2222
Authorization: Bearer <A_token>
```

Variant (victim's, via separator/encoding):

```http
GET /api/v1/account/3333
Authorization: Bearer <A_token>
```

Rules:

- One separator/encoding per request.
- Read (`GET`) first; `POST`/`PUT`/`DELETE` only after read-only proof.
- Cross-account proof is one record, then stop.
- Do not enumerate IDs beyond the one you have.

### 14.1 — Predictable / combo IDs

- [ ] `GET /api/v1/account/3333` (numeric swap)
- [ ] `GET /api/v1/UserA/data/2222` → `GET /api/v1/UserB/data/3333` (path combo)
- [ ] `GET /api/v1/group/CompanyA` → `GET /api/v1/group/CompanyB` (group swap)
- [ ] `POST /api/v1/user/account {"email":"UserA@email.com"}` → `{"email":"UserB@email.com"}` (email swap)
- [ ] `POST /api/v1/group/CompanyA {"email":"userA@CompanyA.com"}` → CompanyB variant

### 14.2 — Structure tricks

- [ ] `{"Account":3333}` (scalar)
- [ ] `{"Account":[3333]}` (array)
- [ ] `{"Account":{"Account":3333}}` (object wrap)
- [ ] `{"Account":2222,"Account":3333,"Account":5555}` (repeated key)
- [ ] `{"Account":[2222,3333,5555]}` (array of IDs)
- [ ] `{"Account":2222,"Account":[3333]}` (mixed)

### 14.3 — Separator / encoding injection

- [ ] `{"Account":"2222%0d%0a3333"}` (CRLF)
- [ ] `{"Account":"2222%0a3333"}` (LF)
- [ ] `{"Account":"2222%0d3333"}` (CR)
- [ ] `{"Account":"2222%003333"}` (null byte)
- [ ] `{"Account":"2222;3333"}` (semicolon)
- [ ] `{"Account":"2222,3333"}` (comma)
- [ ] `{"Account":"2222|3333"}` (pipe)
- [ ] `{"Account":"2222&3333"}` (ampersand)
- [ ] `{"Account":"2222#%3333"}` (#%)
- [ ] `{"Account":"2222%0a%0dcc:3333"}` (CRLF + cc:)

Pattern: send your own ID alongside the victim's via a different separator, encoding, or structure; observe whether the parser resolves to the victim's data instead of (or in addition to) yours.

### 14.4 — Token-shape tricks

- [ ] Predictable token: `{"data":"DflK1df7jSdfa1acaa"}` → `{"data":"DflK1df7jSdfa2dfaa"}` (pattern probe, single request)
- [ ] Token in header vs body mismatch: `X-User-Id: A` with body `{"Account":3333}`

### 14.5 — Content-type & method drift

- [ ] `application/json` → `application/x-www-form-urlencoded` (`Account=3333`)
- [ ] `application/json` → `multipart/form-data`
- [ ] `POST` → `PUT` / `PATCH` / `DELETE` on the same route (read-only first)

## High-value signals

- GraphQL `node(id:)` / `user(id:)` lookup bypasses authorization.
- Mutation accepts `role`, `tenantId`, or `isAdmin`.
- API version older than the UI exposes weaker checks.
- Bulk export returns other users' records.
- JWT `alg:none` or RS256→HS256 accepted for a real action.
- `kid` path traversal or `jku`/`x5u` fetch trusted.
- Rate limit absent per token/tenant but present per IP.
- Hidden parameter accepted that the UI never sends.
- JSON type confusion (array/object/null) bypasses validation.
- Repeated key resolves to a different account (first-wins vs last-wins).
- Separator/encoding in an ID resolves to the victim's record.
- Content-type drift reaches a weaker parser.

## Evidence

- Schema excerpt and the exact query/mutation (raw).
- Paired responses for two accounts (baseline + modified).
- Field-level proof of unauthorized data or action (marker + first 6 chars).
- Decoded JWT before/after (redact signature).
- For JSON/parser tests: exact body, Content-Type, status, body length, error shape.
- For separator tests: exact encoded value and the parser's resolution.
- OOB: Collaborator log excerpt (marker, timestamp, source IP).
- One-sentence impact statement and stop point.
- Redact cookies, tokens, PII; keep raw locally.

## False positives

- Endpoints that require a privileged role by design (documented).
- Schema exposure with no sensitive fields or mutations.
- Rate-limit differences explained by caching or CDN.
- GraphQL introspection enabled but field-level authz is correct.
- JWT `alg:none` rejected at the gateway but not at the app (confirm at the app).
- Hidden field accepted but silently ignored server-side.
- Batch endpoint returns only your own objects.
- Header spoof reflected but not honored by the app.
- Parser rejects malformed JSON with a clean 400 (no type confusion reached).
- Repeated key resolves to your own ID only (no cross-account effect).
- Separator payload returns a 400/500 with no data change.
- Content-Type drift rejected by the framework before parsing.

## Learning engine hooks (optional, recommended)

- `during_testing` signals: `bola_confirmed`, `bfla_confirmed`,
  `mass_assignment_write`, `graphql_node_leak`, `jwt_none_accepted`,
  `jwt_alg_confusion`, `kid_traversal`, `jku_trust`, `hidden_param_accepted`,
  `version_drift`, `rate_limit_absent`, `json_type_confusion`,
  `repeated_key_last_wins`, `repeated_key_first_wins`,
  `separator_resolution`, `null_byte_truncation`, `crlf_id_injection`,
  `content_type_drift`.
- `after_finding` severity calibrated by `prioritization.md`; non-confirmed capped at P2.

## Promotion & FP gate

- Never promote past `OBSERVATION` without reproducing twice from a clean session.
- Apply the ten-question FP gate in `prioritization.md` (Ten-question FP gate) before any report.
- Stop at the first proof of cross-account access, hidden-field write, JWT forge,
  or parser-differential authz bypass.
- No high-volume JWT cracking; targeted wordlist, bounded, logged.
- No high-volume batch abuse; bounded count, log every response.
- `jku`/`x5u` OOB uses only the user-provided Collaborator.
- Mass-assign to admin on your own account first; cross-account proof is single-record.
- JSON malformed tests: bounded length (<=512 bytes), one variant per request.
- Separator/encoding tests: read-only proof first; cross-account proof is a single record.

## Reporting

Include the endpoint, auth context, the missing check, and the data class. For
GraphQL, include the minimal operation and variables. For JWT, include the
decoded claims, the exact forgery, and the endpoint that accepted it. For JSON
parser differentials, include the exact body, Content-Type, and the parser's
resolution. Recommend per-object authorization, per-field authorization, claim
validation, `kid` allowlisting, `jku`/`x5u` pinning, strict JSON schema
validation, and per-tenant rate limits.
