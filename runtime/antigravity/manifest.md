# Antigravity Runtime Manifest

> Reference view generated from `runtime/registry.json` by `skill_registry.py`.

Registry version: `1`  
Foundation: `recon-methodology`

## Skills

| id | route | path | summary |
| --- | --- | --- | --- |
| `recon-methodology` | `foundation` | `skills/recon-methodology.md` | Scope validation, target modeling, passive and active surface discovery, baseline capture and evidence discipline. |
| `subdomain-takeover` | `recon` | `skills/subdomain-takeover.md` | Dangling DNS (CNAME/NS/MX) detection, provider fingerprint matching, NXDOMAIN vs HTTP-body classification, claim procedures, and post-takeover impact assessment (cookies, CORS, CSP, OAuth, TLS). |
| `osint-discovery` | `recon` | `skills/osint-discovery.md` | Passive open-source intelligence using free, keyless tools and public sources: preparation, collection, correlation, analysis and reporting — no dorking, no API-key services. |
| `web-app-mapping` | `recon` | `skills/web-app-mapping.md` | Map routes, parameters, roles and state transitions from what the app already exposes: portrait, business plane, JS/API inventory, response classification, object graph and same-skin collapse — before any testing. |
| `403-bypass` | `recon` | `skills/403-bypass.md` | Bypass 401/403 restrictions via path, header, method, encoding and parsing differentials — scoped and rate-bounded. |
| `auth-bypass` | `auth` | `skills/auth-bypass.md` | Login bypass, password reset abuse, MFA/2FA skip, CAPTCHA/OTP bypass, account enumeration, brute-force resistance bypass, token prediction and session bypass. |
| `access-admin-panel` | `auth` | `skills/access-admin-panel.md` | Admin panel access: discovery, default credentials, authentication bypass (SQLi/NoSQL/XPath/LDAP/array-params/response-manip), and authorization bypass (header/path/method/IDOR) — non-destructive proof only. |
| `2fa-bypass` | `auth` | `skills/2fa-bypass.md` | Two-factor and multi-factor authentication bypass: logic, flow, token, rate-limit and trust-boundary failures. |
| `reset-password` | `auth` | `skills/reset-password.md` | Password reset and account-recovery abuse: host-header poisoning, token manipulation taxonomy, email parameter injection, token prediction/brute-force, enumeration, response manipulation and post-reset session persistence. |
| `idor-access-control` | `idor` | `skills/idor-access-control.md` | Horizontal, vertical and tenant-boundary authorization failures across objects, roles and routes. |
| `sql-injection` | `sqli` | `skills/sql-injection.md` | Error, boolean, time, UNION, stacked, second-order and OOB SQL injection across MySQL, MSSQL, Oracle, PostgreSQL, SQLite, DB2, BigQuery and Cassandra. |
| `reflected-xss` | `xss` | `skills/reflected-xss.md` | Reflected cross-site scripting with output-context selection, filter/WAF bypass ladder, multi-reflection, parameter-name reflection, CSP applicability and browser execution proof. |
| `stored-xss` | `xss` | `skills/stored-xss.md` | Stored/persistent XSS with storage→render mapping, victim-view execution proof, second-order paths, blind XSS callbacks, self-XSS escalation and CSP-on-render check. |
| `dom-xss` | `xss` | `skills/dom-xss.md` | DOM-based cross-site scripting with source→sink tracing, sink-specific payloads, postMessage origin bypass, DOM clobbering, window.name abuse, jQuery selector injection and browser execution proof. |
| `blind-xss` | `xss` | `skills/blind-xss.md` | Blind cross-site scripting in admin/reviewer backends with controlled OOB callback proof, source-IP/UA/timestamp correlation and privileged-context confirmation. |
| `ssrf` | `ssrf` | `skills/ssrf.md` | Internal reachability, URL-parser bypass, cloud metadata, gopher/TCP injection, DNS rebinding, blind SSRF and PDF/headless-browser SSRF chains. |
| `xxe` | `xxe` | `skills/xxe.md` | XML parser entity resolution, file read, OOB exfiltration, SSRF chains, SVG/OOXML/SOAP/SAML contexts and error-based blind XXE. |
| `file-upload` | `upload` | `skills/file-upload.md` | Validation bypass, storage-path abuse, parser differentials, processing-chain exploitation and upload-to-RCE chains across PHP, ASP, JSP, IIS, Nginx, Apache, ImageMagick, FFmpeg and cloud storage. |
| `path-traversal-lfi` | `lfi` | `skills/path-traversal-lfi.md` | File-path control: traversal encoding ladder (single/double/overlong/null-byte), non-recursive strip bypass, OS-specific targets, PHP wrapper exploitation (filter chain RCE, data://, php://input), and LFI-to-RCE escalation via log/session poisoning. |
| `api-testing` | `api` | `skills/api-testing.md` | API recon, OpenAPI/schema mining, BOLA/BFLA, mass assignment, hidden parameters, GraphQL introspection/batching, JWT claim trust, header spoofing, JSON parser differentials and separator-based BOLA injection. |
| `jwt` | `api` | `skills/jwt.md` | JSON Web Token attacks: alg:none, null signature, weak-secret cracking, RS256→HS256 key confusion, kid injection (traversal/SQLi/CMDi), jwk embedding, jku spoofing, x5u/x5c injection, claim tampering and cross-service relay. |
| `oauth` | `api` | `skills/Oauth-2.0.md` | OAuth 2.0 and OpenID Connect flow abuse: redirect_uri bypass (prefix/@/subdomain/path), state bypass, PKCE downgrade, authorization-code theft/reuse/race, scope escalation, ID token claim abuse, and account-linking chains. |
| `open-redirect` | `client` | `skills/open-redirect.md` | Open redirect: parameter/sink discovery, filter-bypass matrix (protocol-relative, userinfo, backslash, encoded, parser confusion), tabnabbing, and chain primitives (OAuth token theft, SSRF, CSRF Referer bypass). |
| `cloud-storage-exposure` | `cloud` | `skills/cloud-storage-exposure.md` | Bucket/container discovery, permission review, non-destructive exposure proof and provider-specific control mapping (S3, GCS, Azure Blob) with ownership verification. |
| `csrf` | `client` | `skills/csrf.md` | Cross-site request forgery on state-changing actions: token bypass taxonomy, SameSite edge cases, JSON/multipart CSRF, method override, OAuth state, CORS chains and clickjacking. |
| `cors` | `client` | `skills/cors.md` | Cross-origin resource sharing misconfiguration: reflected origins, null origin, credentialed reads, lookalike/regex bypasses, Vary: Origin cache poisoning, internal-network CORS, subdomain XSS chains and JSONP comparison. |
| `clickjacking` | `client` | `skills/clickjacking.md` | Framing of sensitive actions without adequate frame protection: XFO/CSP detection, sandbox and frame-busting bypass, multi-step and drag-and-drop UI redress, high-impact targets. |
| `business-logic` | `logic` | `skills/business-logic.md` | Workflow abuse, state-machine gaps, price/value manipulation, race windows, coupon/referral abuse, subscription-tier confusion, account/privilege logic and file/upload logic flaws. |
| `reporting-triage` | `report` | `skills/reporting-triage.md` | Evidence packaging, severity, reproduction steps and disclosure hygiene. |
| `false-positive-analysis` | `triage` | `skills/false-positive-analysis.md` | Structured disproof of weak findings before they reach a report. |
| `ctf-methodology` | `ctf` | `skills/ctf-methodology.md` | Full-machine and Jeopardy CTF workflow: enumeration, foothold, privilege-escalation handoff and proof. |
| `privilege-escalation` | `privesc` | `skills/privilege-escalation.md` | Structured Linux and Windows privilege-escalation checklist and safe escalation ladder. |

## Aliases

- `access-admin-panel` -> `access-admin-panel`
- `account-recovery` -> `reset-password`
- `admin-access` -> `access-admin-panel`
- `admin-bypass` -> `access-admin-panel`
- `admin-panel` -> `access-admin-panel`
- `clickjacking` -> `clickjacking`
- `cname-takeover` -> `subdomain-takeover`
- `cors` -> `cors`
- `cross site scripting` -> `reflected-xss`
- `csrf` -> `csrf`
- `ctf` -> `ctf-methodology`
- `dangling-dns` -> `subdomain-takeover`
- `directory-traversal` -> `path-traversal-lfi`
- `evidence-validation-and-severity-calibration` -> `reporting-triage`
- `false-positive-filter` -> `false-positive-analysis`
- `forgot-password` -> `reset-password`
- `graphql` -> `api-testing`
- `htb` -> `ctf-methodology`
- `idor` -> `idor-access-control`
- `json-web-token` -> `jwt`
- `jwt` -> `jwt`
- `jwt-attack` -> `jwt`
- `lfi` -> `path-traversal-lfi`
- `local-file-inclusion` -> `path-traversal-lfi`
- `oauth` -> `oauth`
- `oauth-attacks` -> `oauth`
- `oauth2` -> `oauth`
- `oidc` -> `oauth`
- `open-redirect` -> `open-redirect`
- `open-source-intelligence` -> `osint-discovery`
- `openid-connect` -> `oauth`
- `osint` -> `osint-discovery`
- `passive-osint` -> `osint-discovery`
- `password-reset` -> `reset-password`
- `path-traversal` -> `path-traversal-lfi`
- `path-traversal-lfi` -> `path-traversal-lfi`
- `privesc` -> `privilege-escalation`
- `privilege escalation` -> `privilege-escalation`
- `race` -> `business-logic`
- `recon` -> `recon-methodology`
- `redirect` -> `open-redirect`
- `reset-password` -> `reset-password`
- `reset-poisoning` -> `reset-password`
- `s3` -> `cloud-storage-exposure`
- `sql injection` -> `sql-injection`
- `sqli` -> `sql-injection`
- `ssrf` -> `ssrf`
- `subdomain-takeover` -> `subdomain-takeover`
- `subtakeover` -> `subdomain-takeover`
- `triage` -> `reporting-triage`
- `url-redirect` -> `open-redirect`
- `xss` -> `reflected-xss`
- `xxe` -> `xxe`

## Routes

- `api`: `api-testing`, `jwt`, `oauth`, `auth-bypass`, `idor-access-control`
- `auth`: `access-admin-panel`, `auth-bypass`, `2fa-bypass`, `reset-password`, `idor-access-control`, `false-positive-analysis`
- `client`: `open-redirect`, `csrf`, `cors`, `clickjacking`, `reflected-xss`, `stored-xss`, `dom-xss`, `blind-xss`
- `cloud`: `cloud-storage-exposure`, `recon-methodology`
- `ctf`: `ctf-methodology`, `privilege-escalation`
- `idor`: `idor-access-control`, `api-testing`, `false-positive-analysis`
- `lfi`: `path-traversal-lfi`, `web-app-mapping`, `false-positive-analysis`
- `logic`: `business-logic`, `api-testing`
- `privesc`: `privilege-escalation`
- `recon`: `subdomain-takeover`, `osint-discovery`, `web-app-mapping`, `403-bypass`
- `report`: `reporting-triage`, `false-positive-analysis`
- `sqli`: `sql-injection`, `web-app-mapping`, `false-positive-analysis`
- `ssrf`: `ssrf`, `api-testing`, `false-positive-analysis`
- `triage`: `reporting-triage`, `false-positive-analysis`
- `upload`: `file-upload`, `web-app-mapping`, `false-positive-analysis`
- `xss`: `reflected-xss`, `stored-xss`, `dom-xss`, `blind-xss`, `false-positive-analysis`
- `xxe`: `xxe`, `api-testing`, `false-positive-analysis`

## Agents

| id | path | role |
| --- | --- | --- |
| `orchestrator` | `runtime/opencode/agents/orchestrator.md` | Owns scope, routes work, enforces gates and closes the session. |
| `recon` | `runtime/opencode/agents/recon.md` | Discovers and maps the authorized attack surface. |
| `hunter` | `runtime/opencode/agents/hunter.md` | Executes safe validation playbooks and captures evidence. |
| `triager` | `runtime/opencode/agents/triager.md` | Disproves weak findings and classifies confirmed impact. |
| `reporter` | `runtime/opencode/agents/reporter.md` | Produces reproducible, severity-scored submissions. |
| `learner` | `runtime/opencode/agents/learner.md` | Distills lessons and updates the learning engine and memory. |
| `recon-agent` | `.opencode/agents/recon-agent.md` | Maps the authorized surface and fingerprints tech/WAF/CDN without testing exploitability. |
| `osint-agent` | `.opencode/agents/osint-agent.md` | Passive OSINT: API-only public-source discovery without search-engine dorking or target contact. |
| `js-agent` | `.opencode/agents/js-agent.md` | Extracts endpoints, secrets, and hidden routes from JavaScript bundles, auth-aware. |
| `fuzzing-agent` | `.opencode/agents/fuzzing-agent.md` | Discovers tech-aware paths and parameters behind the WAF gate. |
| `understand-agent` | `.opencode/agents/understand-agent.md` | Maps the authenticated application, roles, workflows, and live session without testing. |
| `ctf-agent` | `.opencode/agents/ctf-agent.md` | Read-only artifact, file and PCAP analyzer that returns structured findings to the orchestrator. |

## Commands

- `hunt` -> `.opencode/commands/hunt.md` — Run a scoped hunting session against an authorized target.
- `scan` -> `.opencode/commands/scan.md` — Run a low-impact automated scan and triage the output.
- `recon` -> `.opencode/commands/recon.md` — Discover and map the target surface.
- `osint` -> `.opencode/commands/osint.md` — Passive OSINT collection via osint-agent and osint-discovery; no search-engine dorking.
- `understand` -> `.opencode/commands/understand.md` — Explain the current target, findings and open questions.
- `update` -> `.opencode/commands/update.md` — Run the offline writeup ingestion and learning pipeline.
- `report` -> `.opencode/commands/report.md` — Turn a confirmed finding into a submission-ready report.
- `mindmap` -> `.opencode/commands/mindmap.md` — Render the current attack-surface and finding graph.
- `ctf` -> `.opencode/commands/ctf.md` — Solve an authorized CTF challenge or HTB/THM machine (foothold + privilege escalation).
