# Context Ledger

Append-only session context. Newest entries at the top. Keep every row
pipe-delimited and compact (about 3-5 lines per meaningful action).

## Entry format

```text
timestamp | target | action | result | evidence path | next action
```

| Timestamp | Target | Action | Result | Evidence | Next action |
| --- | --- | --- | --- | --- | --- |
| 2026-11-30T08:52Z | account.cake.com | manual recon: baseline, API probes, JS bundle analysis (190 files) | API base /api confirmed (401 code 40107); auth=OTP; org/apikey/payment endpoints mapped | testing/cake.com/account.cake.com/evidence/js/ + responses/ | next: await 2 accounts (OTP inbox or session export) + Collaborator |
| 2026-11-30T08:34Z | account.cake.com | boot: policy intake + preflight + recall + skill load | scope locked to exact host (cake.com apex/*.cake.com OOS); P1; skills auth/api/idor/FP/reporting/recon | testing/cake.com/account.cake.com/notes/ | next: baseline GET, then await 2 accounts + Collaborator |
| 2026-01-01T00:00Z | bootstrap | repository scaffolding only | scope locked to the repository; no live target tested | - | run preflight for the first authorized target |
2026-11-29T10:07Z | 10.129.152.8 (cap) | CTF solve | nmap 21/22/80; /download/0 PCAP leaked FTP nathan:Buck3tH4TF0RM3!; SSH reuse; python3.8 cap_setuid -> root | user.txt 698e668b... / root.txt 9c4e5349... | testing/10.129.152.8/_root/notes/writeup.md | done
| 2026-11-30T16:42Z | 10.129.153.8 (cap) | CTF solve | nmap 21/22/80; authless /download/{0,1,2} PCAP IDOR leaked nathan:Buck3tH4TF0RM3!; cred reuse FTP+SSH; python3.8 cap_setuid -> root | user.txt 3e8bc889... / root.txt a814baca... | testing/10.129.153.8/_root/notes/writeup.md | done |
| 2026-11-30T16:50Z | 10.129.153.8 (cap) | CTF solve (reproduced) | nmap 21/22/80; unauth /download/0 + /download/2 PCAP IDOR; tshark -> nathan:Buck3tH4TF0RM3!; FTP+SSH reuse; getcap python3.8 cap_setuid -> root | user.txt 3e8bc889... / root.txt a814baca... | testing/10.129.153.8/_root/notes/writeup.md | done |
2026-12-02T17:45Z | *.seagate.com | boot+scope lock preflight ok (www anchor) | skills: recon/api/idor/ssrf/jwt/oauth/auth/reset | testing/seagate.com/www.seagate.com/notes/session-bootstrap.md | next: verify/store/portal.lyve
2026-12-02T17:45Z | www.seagate.com | AEM dispatcher blocks /bin/querybuilder.json, .infinity.json, /crx/de, /system/console (520/403 CF); /content/*.json Sling GET exposed (page props only) | evidence: testing/seagate.com/www.seagate.com/scans/aem-probe.txt | next: stop AEM admin path
2026-12-02T17:45Z | partnerreg.seagate.com | forgot_user_id POST discloses account existence ("did not match an existing account") | evidence: testing/seagate.com/partnerreg.seagate.com/responses/*forgotuid-post.html | lead: user enumeration P4
2026-12-02T17:45Z | store.seagate.com | Magento2 GraphQL introspection enabled (633 types, Order/Customer/PlaceOrder present) | evidence: testing/seagate.com/store.seagate.com/scans/*graphql-introspection.json | next: unauth queries + guest cart
2026-12-02T17:45Z | portal.lyve.seagate.com | Bubble Data API /api/1.1/meta exposes 19 types + 60+ workflows; all obj reads return count=0 (privacy rules); version-test same | evidence: testing/seagate.com/portal.lyve.seagate.com/scans/lyve-meta.json | next: needs auth account
2026-12-02T17:20Z | www.seagate.com | understand: AEM+CF site mapped (nav, support hub, contact/escalation forms, warranty lookups) | notes/understanding.md | next: /ww/contacts case lookup testing
2026-12-02T17:15Z | store.seagate.com | understand: CIAM signup (email OTP) -> Magento account 2102466, profile gate cleared | notes/auth_session.md + notes/js_cookies.txt(600) | next: customer_token JWT tests
2026-12-02T17:10Z | myportal.seagate.com | understand: product-reg JSP is anonymous (sn + hidden email/phone, dfws-caller); CF Turnstile on portal | notes/understanding.md | next: serial binding abuse
2026-12-02T17:18Z | store.seagate.com | fuzzing-agent: tech-aware path discovery (32+14 paths, GET only) | Magento EE live (cart/search 200); /customer/* -> mooauth Entra SSO 302; forgotpassword+confirmation 200 forms; /graphql 400 live; REST 403/400; 403 deny /setup /app/etc/env.php /var /media /static /soap | testing/seagate.com/store.seagate.com/{notes/discovery-fuzzing.md,evidence/*store-paths*.tsv} | next: orchestrator auth-free surfaces (forgotpassword, section/load, graphql POST)
2026-12-02T17:18Z | partnerreg.seagate.com | fuzzing-agent: /pppm JSP + param discovery (45 paths, GET only) | 6 public JSPs 200; PasswordServices dispatcher (command/formname/uid/email/password*), support.jsp multipart upload (UPLOAD); /partnerprofile/* 302 -> Azure AD SAML2 (tenant d466216a...); nothing uneuth in WEB-INF/traversal | testing/seagate.com/partnerreg.seagate.com/{notes/discovery-fuzzing.md,evidence/*pr-paths*.tsv} | next: orchestrator PasswordServices command-space + SAML RelayState (http/:80)
2026-12-02T18:30Z | store.seagate.com | Magento2.4 Enterprise: /magento_version, GraphQL introspection 633 types; admin 404, setup/env 403 | evidence: store.seagate.com/scans/ | info F-20261202-002
2026-12-02T18:30Z | myportal.seagate.com | JWT customer_token accepted as auth (JWT-only -> "Welcome, Amr"); tamper rejected; cookie JS-readable, Domain=.seagate.com, sent to checkout.seagate.com (ESW) | evidence: www.seagate.com/evidence/20261202T1820Z-customer-token-exposure.md | LEAD F-20261202-005, needs XSS/vendor leak
2026-12-02T18:30Z | verify.seagate.com | /api/health leaks localhost:8081 EDW bridge; validate/cases gated by recaptcha/JWT | evidence: verify.seagate.com/evidence/api-health.json | info F-20261202-003
2026-12-02T18:30Z | *.seagate.com | closed: AEM admin, /ww/* servlets, Bubble Data API, JWT forgery, mooauth redirect, CF-challenged hosts | evidence: tested-variants.md + FALSE_POSITIVE_DB FP-009..012 | next: 2nd account token replay, XSS sweep
2026-12-02T18:50Z | myportal.seagate.com | 2nd owned account (2102517) registered; JWT-only replay authenticates A and B independently; params do not override | evidence: www/evidence/...exposure.md §A | token = standalone bearer, no session binding
2026-12-02T18:50Z | *.seagate.com | focused XSS sweep 120 probes/15 hosts + path/404 + stored name + DOM: no unescaped reflection; www CF-challenged on '<'; checkout=ESW third-party | evidence: xss-results.txt, exposure.md §B | no exfil vector
2026-12-02T18:50Z | store.seagate.com | reset token bound to customer id + single-use; email param ignored; password reset of owned acct succeeded | evidence: exposure.md §C | reset ATO rejected
2026-12-02T18:50Z | *.seagate.com | stop condition met: downgrade F-005 to hardening medium, close chain | chain-board.md | no reportable high-impact finding
2026-12-02T19:05Z | store.seagate.com | 2nd-account IDOR: address 145314(A)/145320(B) cross-edit both ways, order view/history, custom-module customer_id, section/load | evidence: store.seagate.com/evidence/20261202T1900Z-address-order-idor.md | all NEGATIVE (session-scoped); FP-016/017
2026-12-02T19:05Z | session | CLOSED: no cross-account access on store, no XSS/leak vector earlier; findings remain low/info; no reportable high-impact | notes/session-summary.md | next: user decision (stop / new target)
2026-12-02T19:10Z | *.seagate.com | skill-gap sweep: SQLi(partnerreg neg), path traversal(neg), CORS(neg), CSRF(neg, form_key cookie+SameSite), open redirect(neg), 403 bypass(neg), clickjacking(partnerreg auth pages frameable, info), upload(content-checked) | evidence: notes/skill-coverage-gaps.md + screenshots/clickjack | notest
2026-12-02T19:10Z | myportal.seagate.com | logout does not revoke customer_token JWT (B token still "Welcome, Test" after logout) | evidence: exposure.md §E | strengthens token exposure lead
2026-12-02T19:15Z | myportal.seagate.com | JWT expiry enforced (59s past exp -> anonymous 3420); logout does not revoke | evidence: exposure.md §G/§E | 1h token lifetime confirmed
2026-12-02T19:30Z | report | wrote medium hardening report (customer_token) + informational clickjacking report; FP gate answered; registry check OK; not submitted | myportal.seagate.com/reports/20261202-seagate-customer-token-hardening.md; partnerreg.seagate.com/reports/20261202-partnerreg-clickjacking.md | next: user submits via Bugcrowd VDP
2026-12-02T19:40Z | *.seagate.com | subdomain-takeover validation: 9 dangling CNAMEs (5 ELB/EB, Outreach, Nero, ghs 404); no claimable provider; no wildcard/NS/MX issue | evidence: _wildcard/recon/takeover/20261202T1940Z-assessment.md | no takeover, FP-018
2026-12-02T19:55Z | update | offline pipeline: fetch 0 copied/4 skipped/0 conflicts; process 0 new/0 dup/0 reject; index 4; learn 0 new/15 total; briefing 2026-12-02; audit ok | note: testing/seagate.com/www.seagate.com/notes/update-pipeline-20261202.md | idempotent (2 runs identical)
2026-12-03T13:05Z | 0a4300...academy.net (CORS lab) | environment blocker: bot strict HTTPS-First -> http(s)://stock.<lab> unreachable; apex has no XSS; chain proven locally instead | testing/web-security-academy.net/0a43005004e539b485f978b400b60054.web-security-academy.net/notes/CORS-lab-blocker.md | next: ask user re bot policy
