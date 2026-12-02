# Skill Router — Trigger Mapping & Discovery

| Field | Value |
| --- | --- |
| **Version** | `1.0` (registry version `1`) |
| **Last Updated** | `2026-12-02` |
| **Purpose** | Route hunters to the correct skills based on the discovered attack surface. |
| **Authoritative sources** | `runtime/registry.json` and `scripts/skill_registry.py` are AUTHORITATIVE. |
| **Compatibility status** | This table is a human-readable compatibility cross-check, not a second registry. |

> **Use the resolver before testing.** Run
> `python3 scripts/skill_registry.py resolve --scenario "<surface and technique>" --mode test --paths-only`
> so every matching skill loads automatically. If this table and the resolver
> disagree, the resolver and `runtime/registry.json` win. Record every deferral
> with a reason in
> `testing/<root-domain>/<subdomain>/notes/tested-variants.md` and
> `memory/CONTEXT_LEDGER.md`.

All paths in this file are shown relative to the hunting root. From
`references/`, prefix a path with `../` to open it.

## How to use this router

1. Find the discovered surface in the left column of the matching section.
2. Read the **Trigger Surface** description and confirm it matches the live behavior.
3. Load **ALL** skills in **Skills to Load** from `skills/<skill>.md` or `.agents/skills/<skill>/SKILL.md`.
4. Skip a skill only when a **When NOT to Load** condition applies; record the deferral and the reason.
5. Use the reference links for exact file paths, then run the resolver so the registry remains the source of truth.

### Resolver gate

```bash
python3 scripts/skill_registry.py resolve \
  --scenario "<surface and technique>" \
  --mode test \
  --paths-only
```

- Treat the output as ordered. The foundation skill is always first.
- Load every returned path. If the resolver returns foundation only, record the coverage gap and proceed with the foundation plus the closest registered skill.
- Never invent a skill ID or a path.
- Never start a payload before the gate passes.

### Foundation paths

- [skills/master-bugbounty-rules.md](../skills/master-bugbounty-rules.md) — runtime foundation rules; load first.
- [.agents/skills/learning-engine-integration/SKILL.md](../.agents/skills/learning-engine-integration/SKILL.md) — five-hook contract; load second.
- [skills/recon-methodology.md](../skills/recon-methodology.md) — registry foundation returned first by the resolver.

### Runtime support

- `runtime/opencode/loader.md` — entry point; load `ORCHESTRATION.md` and `manifest.md` at boot.
- `runtime/opencode/ORCHESTRATION.md` — phase gates and agent ownership; load at the first phase gate.
- `runtime/opencode/manifest.md` — generated inventory; never the source of truth.
- `runtime/opencode/agents/*.md` — agent role contracts.
- `runtime/opencode/loader.md` — on-demand activation rules and the boot sequence.
- `runtime/opencode/ORCHESTRATION.md` — session initialization, phase gates, and routing.

---

## FOUNDATION (always first)

| Attack Surface | Trigger Surface | Skills to Load | When NOT to Load | Key Patterns |
| --- | --- | --- | --- | --- |
| Session boot / every hunt | New authorized session; before any test; after context compaction | `master-bugbounty-rules`, `learning-engine-integration` | Never skip; do not bulk-load specialist skills at boot | Load rules, then hooks; read `agent-briefing.md` first, then `AGENTS.md`; record `READY TO HUNT`. |
| Registry foundation | Recon, methodology, scope, mapping, baseline, evidence | `recon-methodology` | Never skip; the resolver always returns it first | Validate scope, model the target, capture a baseline, and preserve evidence discipline. |
| Learning recall | Before recon or a new vulnerability class | `learning-engine-integration`, `recon-methodology` | No active session or no learning hooks available | Call `before_recon`; attach lessons, patterns, ordered skills, and priority. |

---

## Authentication & Identity

| Attack Surface | Trigger Surface | Skills to Load | When NOT to Load | Key Patterns |
| --- | --- | --- | --- | --- |
| Login form | Username/password or email/password POST; session cookie or token issued | `auth-bypass`, `idor-access-control`, `false-positive-analysis` | No login surface; static public content only | Username enumeration, response differential, session fixation, cookie flags, rate-limit gaps, default-credential checks only when authorized. |
| Magic link / passwordless | Email-delivered login link or token; no password step | `auth-bypass`, `false-positive-analysis` | No email-delivered token or passwordless flow | Token reuse, token binding to user, expiry, cross-account replay, email-change race. |
| Registration | Self-service account creation; invite or open signup | `auth-bypass`, `idor-access-control` | No self-service account creation | Duplicate-email behavior, role/tenant mass assignment, invite reuse, verification bypass. |
| OAuth / OIDC | Third-party identity provider; `redirect_uri`, `state`, `code`, `id_token` | `oauth`, `auth-bypass`, `csrf`, `api-testing` | No third-party identity provider or OAuth callback | Redirect allow-list bypass, missing/weak `state`, code reuse, PKCE downgrade, token audience confusion, account-linking takeover. |
| JWT / Bearer token | `Authorization: Bearer`, JWT cookie, `alg`/`kid`/`jku`/`jwk` header fields | `jwt`, `api-testing`, `auth-bypass`, `false-positive-analysis` | No JWT issuance or server-side verification | `alg:none`, null signature, weak secret, RS256→HS256 confusion, `kid` injection, `jku`/`x5u` spoofing, claim tampering, cross-service relay. |
| SAML | SAML assertion, metadata, ACS endpoint, XML signature | `auth-bypass`, `xxe`, `api-testing` | No SAML/XML assertion flow | XML signature wrapping, comment truncation, audience/recipient mismatch, XXE in metadata, assertion replay. |
| 2FA / TOTP | Second-factor prompt; TOTP or authenticator code | `auth-bypass`, `business-logic`, `false-positive-analysis` | No second factor; single-factor only | Response manipulation, code reuse, race windows, backup-path bypass, trusted-device abuse. |
| SMS / email OTP | One-time code delivered by SMS or email | `auth-bypass`, `business-logic` | No OTP delivery channel | Code reuse, expiry, cross-account binding, rate-limit gaps, race on verification, delivery-channel swap. |
| Backup codes | Static recovery codes for MFA | `auth-bypass`, `business-logic` | No recovery-code feature | Code reuse, weak generation, lack of invalidation after use, enumeration. |
| WebAuthn / FIDO2 | Browser credential API; authenticator registration/assertion | `auth-bypass`, `cors` | No browser credential/authenticator flow | Origin/RP-ID checks, challenge reuse, user-verification downgrade, credential confusion. Coverage gap: no dedicated WebAuthn skill is registered. |
| Reset link | Password-reset link with token in URL or body | `reset-password`, `auth-bypass`, `idor-access-control`, `false-positive-analysis` | No password-reset or recovery link | Token reuse, token not bound to user, host-header poisoning, expiry, cross-account replay, referrer leakage. |
| Reset code | Numeric or alphanumeric reset code | `reset-password`, `auth-bypass`, `business-logic` | No numeric/alphanumeric reset code | Brute-force resistance, rate limits, code binding, reuse, race on verification. |
| Security questions | Knowledge-based recovery challenge | `auth-bypass`, `false-positive-analysis` | No knowledge-based recovery | Guessable answers, answer reuse, enumeration, weak reset path after failure. |
| Verification via old password | Re-authentication or old-password check before a sensitive action | `auth-bypass`, `idor-access-control` | No re-authentication or old-password check | Missing re-auth, password-confusion, session swap, bypass via alternate endpoint. |

---

## Authorization & Access Control

| Attack Surface | Trigger Surface | Skills to Load | When NOT to Load | Key Patterns |
| --- | --- | --- | --- | --- |
| User / object IDs | Numeric, UUID, slug, nested, or array identifiers in requests | `idor-access-control`, `api-testing`, `false-positive-analysis` | No object identifiers or per-user resources | Swap IDs across two controlled accounts; test nested and array IDs; compare status, body, and state. |
| Tenant / org ID | `tenant_id`, `org_id`, `workspace`, `account_id` in body, query, or header | `idor-access-control`, `api-testing`, `auth-bypass` | Single-tenant app with no org boundary | Client-trusted tenant header, cross-tenant read/write, tenant switch without re-auth, export leakage. |
| Resource paths | Path-addressable resources such as `/users/123`, `/files/abc` | `idor-access-control`, `web-app-mapping` | No path-addressable resources | Path normalization, trailing slash, encoded separators, sibling-path traversal, case confusion. |
| Filter / query params | Search, sort, filter, pagination, export, or report parameters | `idor-access-control`, `api-testing`, `web-app-mapping` | No filters, search, sort, or pagination | Filter bypass, hidden fields, pagination leakage, export scope creep, parameter pollution. |
| RBAC roles | Role names, role IDs, permissions, or scope claims | `idor-access-control`, `auth-bypass`, `business-logic` | No role model; single privilege level | Vertical escalation, role injection, missing server-side checks, role change without re-auth. |
| Admin / support actions | Admin panel, support console, moderation, impersonation | `access-admin-panel`, `idor-access-control`, `auth-bypass`, `business-logic` | No admin/support surface in scope | Hidden admin routes, default credentials, forced browsing, header/path authorization bypass, support impersonation, privileged action replay, cross-tenant support access. |
| Feature gates | Plan, entitlement, beta, or feature-flag checks | `idor-access-control`, `api-testing` | No feature flags or plan gates | Client-only gate, header/parameter override, direct API call, downgrade/upgrade abuse. |

---

## API & GraphQL

| Attack Surface | Trigger Surface | Skills to Load | When NOT to Load | Key Patterns |
| --- | --- | --- | --- | --- |
| REST endpoints | `/api/*`, versioned paths, JSON or form APIs | `api-testing`, `idor-access-control`, `auth-bypass` | No HTTP API; static site only | Authz per object and role, method switching, version drift, mass assignment, pagination leaks. |
| JWT-authenticated APIs | Bearer token or signed session token on API calls; JWKS endpoint | `jwt`, `api-testing`, `auth-bypass` | No JWT or token verification | `alg:none`, key confusion, weak secret, `kid`/`jku`/`jwk` injection, claim escalation, cross-service relay. |
| JSON bodies | JSON request body with nested objects, arrays, or hidden fields | `api-testing`, `sql-injection`, `idor-access-control` | No JSON parser or body input | Duplicate keys, type coercion, array/object confusion, mass assignment, parser differentials. |
| GraphQL queries | `query`, `node(id:)`, fragments, aliases, nested lookups | `api-testing`, `idor-access-control` | No GraphQL endpoint | Object-level authz, alias batching, nested resolver leaks, field-level authorization. |
| GraphQL mutations | `mutation` operations that create, update, or delete | `api-testing`, `idor-access-control`, `business-logic` | No GraphQL writes | Missing authz on mutations, mass assignment, cross-tenant writes, replay and race. |
| GraphQL introspection | `__schema`, `__type`, schema disclosure | `api-testing` | No GraphQL endpoint | Schema exposure, hidden mutations, deprecated fields, authorization clues. |
| Hidden methods | `OPTIONS`, `TRACE`, `PATCH`, method override headers | `api-testing`, `web-app-mapping` | No method override or alternate verbs | `X-HTTP-Method-Override`, `_method`, verb tampering, auth bypass on alternate methods. |
| Webhooks | Outbound callback registration, URL fetch, event delivery | `ssrf`, `api-testing`, `business-logic` | No outbound callback or webhook feature | SSRF via webhook URL, signature bypass, replay, cross-tenant event leakage, retry abuse. |

---

## Client-Side & JS

| Attack Surface | Trigger Surface | Skills to Load | When NOT to Load | Key Patterns |
| --- | --- | --- | --- | --- |
| JS bundles | Application JavaScript, inline scripts, chunks, service workers | `web-app-mapping`, `auth-bypass`, `api-testing` | No JavaScript or only static HTML | Hidden endpoints, feature flags, role strings, API keys, DOM sinks, source-map paths. Coverage gap: no dedicated JS-analysis skill is registered; use the `js-agent` plus `web-app-mapping` and `api-testing`. |
| Source maps | `.map` files or source-map references in bundles | `web-app-mapping`, `api-testing` | No bundles or source-map references | Original routes, hidden modules, internal hostnames, comments, auth logic. |
| Client routes | SPA router paths, hash routes, lazy-loaded modules | `web-app-mapping` | Server-rendered app with no client router | Route guards that are client-only, hidden admin routes, unlinked views. |
| Open redirect | URL/redirect parameter, `Location` header, `window.location`, `window.open` | `open-redirect`, `web-app-mapping`, `false-positive-analysis` | No navigation target or URL parameter | Protocol-relative, userinfo, backslash, encoding/parser confusion, tabnabbing, OAuth/SSRF/CSRF chains. |
| Forms / reflected content | User input reflected in HTML, attributes, JS, or errors | `reflected-xss`, `stored-xss`, `false-positive-analysis` | No user-controlled output or form reflection | Context-specific XSS, stored XSS, CSP behavior, encoding bypass, execution proof. |
| Markdown / rich text | Markdown, HTML preview, WYSIWYG, support-ticket rendering | `stored-xss` | No rich-text or markdown rendering | HTML injection, sanitizer bypass, stored XSS in reviewer/admin view, CSP on the exact route. |
| postMessage | `window.postMessage`, cross-window or iframe messaging | `dom-xss` | No cross-window messaging | Missing origin check, wildcard target origin, dangerous sink, message replay. |

---

## Injection & Parsing

| Attack Surface | Trigger Surface | Skills to Load | When NOT to Load | Key Patterns |
| --- | --- | --- | --- | --- |
| SQL | Database-backed query, ORM raw fragment, search, filter | `sql-injection`, `web-app-mapping`, `false-positive-analysis` | No database-backed input; static content | Error, boolean, time, UNION, stacked; query/path/header/cookie/JSON/XML contexts; stable baseline. |
| XSS sinks | HTML, attribute, URL, JS string, CSS, JSONP, DOM sink | `reflected-xss`, `stored-xss`, `dom-xss`, `blind-xss`, `false-positive-analysis` | No HTML/JS/DOM sink | Reflected, stored, DOM; context-appropriate canary; victim-view proof; CSP check on the rendering route. |
| SSTI | Server-side template rendering of user input | `web-app-mapping`, `reflected-xss`, `false-positive-analysis` | No server-side template rendering | Engine-specific arithmetic, `config`, `self`, `cycler`, `lipsum`; rendered-output proof. Coverage gap: no dedicated SSTI skill is registered. |
| SSRF / URL fetchers | Server fetches a user-supplied URL, image, import, preview, webhook | `ssrf`, `api-testing`, `false-positive-analysis` | No server-side URL fetch | Scheme/IP/redirect/DNS-rebinding bypasses; collaborator callback; metadata reachability; stop before secrets. |
| XXE / XML | XML, SVG, DOCX/XLSX, PDF, SAML, SOAP parser | `xxe`, `api-testing`, `false-positive-analysis` | No XML parser | Internal entity expansion, local file read, parameter entities, OOB callback, SVG/Office vectors. |
| File uploads | Multipart upload, avatar, document, import, attachment | `file-upload`, `web-app-mapping`, `false-positive-analysis` | No upload/import feature | Extension/MIME mismatch, polyglot, storage path, inline serving, zip-slip, image-processing SSRF. |
| Path traversal / LFI | File path, download name, template path, archive entry, `include()`/`require()` | `path-traversal-lfi`, `file-upload`, `false-positive-analysis` | No file path, download, template, or include parameter | `../`, encoded/double-encoded, Unicode, absolute path, Windows separators, null byte, PHP wrappers, filter-chain RCE, log/session poisoning. |
| Command injection | Shell, subprocess, argument, or environment-variable input | `web-app-mapping`, `false-positive-analysis` | No shell/command execution surface | Separators, subshells, newline, argument injection, blind/time-based, environment-variable injection. Coverage gap: no dedicated command-injection skill is registered. |

---

## Infrastructure & Perimeter

| Attack Surface | Trigger Surface | Skills to Load | When NOT to Load | Key Patterns |
| --- | --- | --- | --- | --- |
| CORS | `Origin` reflection, credentialed cross-origin API | `cors`, `api-testing`, `false-positive-analysis` | No cross-origin API or browser credential flow | Reflected origin, wildcard with credentials, null origin, preflight gaps, sensitive cross-origin read. |
| Cache | CDN or reverse-proxy cache; `Cache-Control`, `Vary`, cache keys | `web-app-mapping` | No shared cache/CDN layer | Cache poisoning, cache deception, unkeyed headers, variant confusion. Coverage gap: no dedicated cache skill is registered. |
| Host headers | `Host`, `X-Forwarded-Host`, `X-Original-URL`, absolute URLs | `web-app-mapping` | No reverse proxy or host-based routing | Host-header poisoning in reset links, routing bypass, absolute-URL confusion. Coverage gap: no dedicated host-header skill is registered. |
| CDN | Edge layer, origin shielding, CDN-hosted assets | `recon-methodology`, `cloud-storage-exposure` | No CDN or edge layer | Origin discovery, cache behavior, CDN misconfiguration, shared-infrastructure scope traps. |
| Subdomains | DNS names, certificate transparency, wildcard scope | `recon-methodology`, `subdomain-takeover`, `osint-discovery` | Single host; no subdomain scope | Passive-first discovery, CNAME takeover, scope-safe resolution, wildcard boundaries. |
| Subdomain takeover | Dangling CNAME/NS/MX, provider fingerprint, NXDOMAIN | `subdomain-takeover`, `false-positive-analysis` | No external DNS delegation or third-party CNAME | NXDOMAIN vs fingerprint match, claimability, GitHub domain verification, NS/MX severity, benign canary proof, cleanup. |
| VPN / Vcenter / SharePoint appliances | Enterprise appliance login or management surface | `recon-methodology`, `api-testing`, `xxe` | No appliance or enterprise infrastructure in scope | Version fingerprint, default paths, known appliance auth flaws, XML/SOAP parsing. Coverage gap: no dedicated appliance skill is registered. |
| NTLM | Windows/AD authentication, `WWW-Authenticate: NTLM` | `recon-methodology`, `auth-bypass` | No Windows/AD authentication surface | NTLM relay/coercion indicators, credential leakage, auth downgrade. Coverage gap: no dedicated NTLM skill is registered. |

---

## Stateful & Realtime

| Attack Surface | Trigger Surface | Skills to Load | When NOT to Load | Key Patterns |
| --- | --- | --- | --- | --- |
| WebSockets | Persistent bidirectional channel; `ws://` or `wss://` | `api-testing`, `business-logic` | No persistent bidirectional channel | Authz on messages, origin checks, cross-tenant channels, message replay, state desync. Coverage gap: no dedicated WebSocket skill is registered. |
| Race conditions | Concurrent state change, limited action, coupon, credit | `business-logic`, `api-testing`, `false-positive-analysis` | No concurrent state change or limited action | Parallel requests, invariant measurement, small controlled burst, replay, idempotency gaps. |
| One-time actions | Invite, approval, reset, delete, or single-use token | `business-logic`, `auth-bypass`, `false-positive-analysis` | No token, invite, or single-use action | Reuse, replay, parallel redeem, state desync, missing invalidation. |
| Payments | Billing, coupon, refund, credit, subscription, trial | `business-logic`, `api-testing`, `idor-access-control` | No billing/payment/credit workflow | Price/quantity tampering, coupon stacking, refund abuse, currency rounding, cross-tenant billing access. |

---

## Cloud / Mobile / AI / Web3

| Attack Surface | Trigger Surface | Skills to Load | When NOT to Load | Key Patterns |
| --- | --- | --- | --- | --- |
| Buckets | S3, Azure Blob, GCS, CDN origin, signed URL | `cloud-storage-exposure`, `recon-methodology`, `false-positive-analysis` | No cloud storage references | List/read permissions, signed-URL scope, backups, exports, public objects; stop at first sensitive object. |
| IAM | Cloud role assumption, access keys, service accounts | `cloud-storage-exposure`, `auth-bypass`, `idor-access-control` | No cloud IAM or role-assumption surface | Over-permissive roles, confused-deputy, credential exposure, cross-account trust. Coverage gap: no dedicated IAM skill is registered. |
| LLM / AI | Chat, completion, prompt, agent, or model-backed feature | `api-testing`, `web-app-mapping`, `false-positive-analysis` | No model, prompt, or AI feature | Prompt injection, tool abuse, data exfiltration, authz on model actions. Coverage gap: no dedicated AI/LLM skill is registered. |
| APK | Android app, mobile API, deep link, certificate pinning | `recon-methodology`, `api-testing`, `auth-bypass` | No mobile app or APK in scope | Hardcoded endpoints/secrets, weak pinning, exported components, mobile-only auth paths. Coverage gap: no dedicated mobile skill is registered. |
| Smart contracts | Blockchain contract, wallet, token, or dApp | `recon-methodology`, `false-positive-analysis` | No blockchain/contract surface | Access control, reentrancy indicators, signature replay, front-running. Coverage gap: no dedicated Web3 skill is registered. |

---

## Workflow & Chain

| Attack Surface | Trigger Surface | Skills to Load | When NOT to Load | Key Patterns |
| --- | --- | --- | --- | --- |
| Business logic | Multi-step workflow, state machine, limits, approvals | `business-logic`, `api-testing`, `idor-access-control` | No multi-step workflow or business rule | Step skip/replay/reorder, negative values, limit bypass, state desync, approval abuse. |
| Exploit chains | Validated primitive that may unlock a boundary | `business-logic`, `reporting-triage`, `false-positive-analysis` | No validated primitive to chain | Fact → unlock → next skill → proof → stop condition; cross-user, cross-tenant, admin, money, data, backend trust. |
| Business context | Identity, money, tenant, admin, or support model | `business-logic`, `recon-methodology`, `reporting-triage` | No business/tenant/money context to model | Map authority decisions, trust boundaries, sensitive exports, and the highest-value workflow. |

---

## Validation & Reporting

| Attack Surface | Trigger Surface | Skills to Load | When NOT to Load | Key Patterns |
| --- | --- | --- | --- | --- |
| Response diff | Baseline vs attack response pair with a control | `false-positive-analysis`, `reporting-triage` | No baseline/attack pair to compare | Compare status, length, body substring, headers, timing, and state; ignore jitter, cache, generic errors, SPA shells. Coverage gap: no dedicated response-diff skill is registered; apply `AGENTS.md` §8.3 and `false-positive-analysis`. |
| False-positive filter | Candidate finding needing disproof | `false-positive-analysis` | No candidate finding to disprove | FP-DB signature check, replay 2x, control pair, cross-context, scope ownership. Resolver alias: `false-positive-filter`. |
| Evidence validation | Evidence package before severity assignment | `reporting-triage`, `false-positive-analysis` | No evidence package | Raw baseline/attack pair, account/role/tenant context, state proof, redaction, scope citation. Resolver alias: `evidence-validation-and-severity-calibration`. |
| Structured summary | Session findings ready for synthesis | `reporting-triage`, `false-positive-analysis` | No session findings to summarize | Findings by state, evidence paths, priority, open questions, next best action. |
| Report writer | User explicitly requests a submission-ready report | `reporting-triage` | User has not requested a report; never auto-report | One finding per report; title, impact, reproduction, evidence, severity, remediation, disclosure hygiene. Coverage gap: no dedicated report-writer skill is registered; `reporting-triage` covers it. |

---

## Registry reconciliation

- `runtime/registry.json` is canonical. This router is a human index, not a second registry.
- If a surface maps to a skill that is not registered, record a coverage gap in `testing/<root-domain>/<subdomain>/notes/tested-variants.md` and `memory/CONTEXT_LEDGER.md`.
- Use the resolver's foundation plus the closest registered skill. Never invent a skill ID or a path.
- If the resolver returns foundation only, say so and proceed with the foundation plus the closest registered skill.

### Unregistered surface classes

| Surface class | Closest registered skills | Required action |
| --- | --- | --- |
| SSTI | `web-app-mapping`, `reflected-xss`, `false-positive-analysis` | Record the coverage gap; prove rendered output. |
| Command injection | `web-app-mapping`, `false-positive-analysis` | Record the coverage gap; prove server-side execution safely. |
| Cache poisoning | `web-app-mapping` | Record the coverage gap; prove cache behavior with a harmless marker. |
| Host-header injection | `reset-password` (reset links), `web-app-mapping` | Record the coverage gap; prove the poisoned link or routing effect. |
| WebSocket abuse | `api-testing`, `business-logic` | Record the coverage gap; prove message-level authz. |
| Cloud IAM | `cloud-storage-exposure`, `auth-bypass`, `idor-access-control` | Record the coverage gap; prove least-privilege impact. |
| Mobile / APK | `recon-methodology`, `api-testing`, `auth-bypass` | Record the coverage gap; test only in-scope mobile APIs. |
| LLM / AI | `api-testing`, `web-app-mapping`, `false-positive-analysis` | Record the coverage gap; prove model/tool impact. |
| Web3 | `recon-methodology`, `false-positive-analysis` | Record the coverage gap; do not invent a Web3 skill. |
