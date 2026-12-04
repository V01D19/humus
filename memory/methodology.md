# Methodology

The operating loop is: **scope -> model -> hypothesize -> test -> disprove ->
report -> learn**.

## 1. Scope

- Read the program policy twice.
- Record allowed assets, excluded classes and testing constraints.
- Preflight must pass before any request.

## 2. Model

- Map hosts, routes, roles, data flows and trust boundaries.
- Identify where user input crosses into a privileged component.
- Write hypotheses as candidate findings, not vulnerabilities.

## 3. Hypothesize

- Prefer hypotheses with a credible path to sensitive data or state change.
- Score with `prioritization.md` and the learning engine.
- Choose the smallest test that can raise or lower confidence.

## 4. Test

- Capture baseline, test and control.
- Repeat differential tests to exclude noise.
- Stay inside rate limits and program rules.
- Stop at the first proof of impact.

## 5. Disprove

- Run the false-positive checklist.
- Verify scope and ownership.
- Confirm the boundary with two accounts or tenants.
- Record the rejection reason, not just the outcome.

## 6. Report

- One finding per report.
- Reproduction steps, evidence, impact, severity, remediation.
- Redact secrets and customer data.
- Attach the triage rationale.

## 7. Learn

- Distil one lesson per session.
- Update patterns only with evidence.
- Regenerate the briefing and audit the engine.

## Decision rules

- If two hypotheses compete, test the one with higher impact and lower request cost.
- If a test is ambiguous after three controlled attempts, downgrade it.
- If impact cannot be explained in one sentence, it is not ready to report.

<!-- BEGIN GENERATED: writeup-lessons -->
## Generated lessons

- [auth] Bind reset tokens to the user and invalidate them after one use. (source: https://example.org/writeups/password-reset-token-reuse)
- [auth] Prove account takeover with two controlled accounts, never a real user. (source: https://example.org/writeups/password-reset-token-reuse)
- [evidence] Stop at the first sensitive record. Dumping more data increases harm and weakens the report. (source: internal)
- [idor] Always verify exact subdomain and asset inclusion in the program scope table before deep-testing API hosts, as related subdomains may be out of scope. (source: https://medium.com/@tanjimul_islam/how-i-discovered-my-first-idor-via-api-downgrade-aabf7e300772)
- [idor] Authorization checks on write methods like POST do not guarantee protection on GET or other HTTP methods for the same object ID. (source: https://medium.com/@tanjimul_islam/how-i-discovered-my-first-idor-via-api-downgrade-aabf7e300772)
- [idor] Confirm cross-tenant impact with two accounts before reporting IDOR. (source: https://example.org/writeups/tenant-header-idor)
- [idor] Legacy API versions (/api/v1/) may omit security controls present in newer versions (/api/v2/), such as response encryption or strict access middleware. (source: https://medium.com/@tanjimul_islam/how-i-discovered-my-first-idor-via-api-downgrade-aabf7e300772)
- [idor] Publicly visible media or CDN URLs often leak sequential or internal numeric object IDs useful for IDOR testing. (source: https://medium.com/@tanjimul_islam/how-i-discovered-my-first-idor-via-api-downgrade-aabf7e300772)
- [idor] Sequential, unauthenticated file-download routes on a capture/dashboard feature are high-yield: harvested PCAPs can leak plaintext service credentials. (source: testing/10.129.153.8/_root/notes/writeup.md)
- [idor] Test every tenant/owner field the client controls, not just object ids. (source: https://example.org/writeups/tenant-header-idor)
- [methodology] Always capture a baseline before testing; differential evidence is what separates a finding from a guess. (source: internal)
- [privesc] A `cap_setuid` capability on a general-purpose interpreter (python/perl/node) is root-equivalent; check `getcap -r /usr/bin` before kernel exploits. (source: testing/10.129.153.8/_root/evidence/privesc.txt)
- [reporting] State the security boundary crossed, not the payload used. Reviewers fund impact, not syntax. (source: internal)
- [scope] Confirm asset ownership before testing; shared CDN and third-party hosts are a common scope trap. (source: internal)
- [ssrf] Correlate the callback source IP and user-agent before claiming SSRF. (source: https://example.org/writeups/image-importer-ssrf)
- [ssrf] Stop at metadata reachability; do not read credentials. (source: https://example.org/writeups/image-importer-ssrf)
- [triage] A 500 response is not proof of injection. Reproduce with a control and show the interpreted query or a stable differential. (source: internal)
- [xss] Check CSP on the exact route that renders the stored content. (source: https://example.org/writeups/support-preview-xss)
- [xss] Prove stored XSS in the victim's actual view, not the submitter's. (source: https://example.org/writeups/support-preview-xss)
<!-- END GENERATED: writeup-lessons -->
