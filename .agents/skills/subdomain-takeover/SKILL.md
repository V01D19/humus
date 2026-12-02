---
id: subdomain-takeover
name: Subdomain Takeover
description: "Dangling DNS (CNAME/NS/MX) detection, provider fingerprint matching, NXDOMAIN vs HTTP-body classification, claim procedures, and post-takeover impact assessment (cookies, CORS, CSP, OAuth, TLS)."
aliases: [subdomain-takeover, subtakeover, dangling-dns, cname-takeover]
triggers: [subdomain takeover, dangling cname, dangling dns, unclaimed bucket, cname takeover, ns takeover, mx takeover, subjack, subzy]
route: recon
---

# Subdomain Takeover

<!-- Authority: AGENTS.md > prioritization.md > this skill. Do not weaken scope, evidence or FP gates. -->
<!-- Tool watchdog applies: any enumerator / takeover scanner / claim attempt > 5 minutes triggers the check below. -->
<!-- OOB uses only the user-provided Collaborator/Interactsh domain. Never self-trigger. -->
<!-- Stop at first proof: resource is unclaimed AND claimable, confirmed by a benign canary. -->
<!-- No destructive claims: do not claim a real production resource; use a canary and clean up. -->
<!-- CNAME exists ≠ takeover possible. Only claimable + unclaimed is a finding. -->

## When to use

A subdomain has a DNS record (CNAME, NS, or MX) pointing to an external service
that may be deprovisioned or unclaimed.

Also use when:

- A subdomain enumeration pass reveals CNAMEs to `*.s3.amazonaws.com`, `*.github.io`, `*.herokuapp.com`, `*.netlify.app`, etc.
- A CNAME target returns NXDOMAIN (highest-confidence dangling signal).
- An NS delegation points to a nameserver domain that is expired or available.
- An MX record points to a deprovisioned mail service.
- A wildcard DNS (`*.target.com`) exists to a third-party service.

Out of scope (load the listed skill):

- Active subdomain enumeration methodology → `recon-methodology`
- SSRF allowlist bypass using a taken-over subdomain → `ssrf`
- CORS trust on `*.target.com` → `cors`
- XSS under target origin via takeover → `reflected-xss` / `stored-xss`
- Host header routing after takeover → `403-bypass`

## Preconditions

- Scope confirmed by `runtime_preflight.py` with explicit `--scope` patterns.
- A subdomain list (from passive sources: `subfinder`, `crt.sh`, `waybackurls`).
- DNS resolution working (`dig`, `dnsx`).
- A browser or `curl` for fingerprint matching.
- A benign canary page prepared for claim confirmation.
- Stop condition written: first confirmed claimable resource with canary proof, then stop.
- Tool watchdog armed (see below).

## Tool watchdog (mandatory rule)

Any command running **more than 5 minutes** triggers:

1. Is it producing output? Inspect log, stdout, `ps -o pid,etime,pcpu,pmem,cmd -p <pid>`, `lsof -p <pid>`.
2. Is it stuck? No new lines in 60s, CPU ~0%, network idle.
3. **Ask the user before killing.** Report: elapsed, last output line, suspected cause, exact kill command.
4. On approval: `SIGTERM`, wait 10s, then `SIGKILL`.
5. Record in `notes/session-bootstrap.md`: tool, start UTC, kill UTC, reason, evidence path.

Applies to `subfinder`, `subjack`, `subzy`, `dnsreaper`, `nuclei`, `ffuf`.

## Phase 0 — Detection ladder (4 stages)

Detection is a staged pipeline. The first three stages are DNS-only (free, zero load on the target) [citation:1][citation:6].

### Stage 1 — Resolve the full chain

```bash
subfinder -d target.com -o subs.txt
dnsx -l subs.txt -cname -resp -o resolved.txt
```

- [ ] Store the full CNAME chain, not just the endpoint. The chain identifies the provider [citation:1].
- [ ] Record terminal A/AAAA records.

### Stage 2 — Classify the DNS answer

- [ ] `NXDOMAIN` = the target domain does not exist (highest-confidence dangling signal) [citation:1].
- [ ] `NODATA` = the name exists but no records of that type (different signal, may still be claimable).
- [ ] NS delegation: if a subdomain's NS records point to nameservers that no longer serve the zone, expect `SERVFAIL` or `REFUSED` — different failure mode, same class [citation:1].

### Stage 3 — Match against provider fingerprints

| Provider | CNAME pattern | HTTP fingerprint | Claimable? |
| --- | --- | --- | --- |
| AWS S3 | `s3.amazonaws.com` | `<Code>NoSuchBucket</Code>` / `The specified bucket does not exist` | Yes — create bucket in original region |
| GitHub Pages | `github.io` | `There isn't a GitHub Pages site here` | Yes — only if domain not verified |
| Heroku | `herokuapp.com` / `herokudns.com` | `No such app` | Yes — create app with matching name |
| Netlify | `netlify.com` / `netlify.app` | `Not Found - Request ID:` | Yes |
| WordPress.com | `wordpress.com` | `Do you want to register .*.wordpress.com?` | Yes |
| Help Scout | `helpscoutdocs.com` | `No settings were found for this company:` | Yes |
| Azure | `azurewebsites.net` / `cloudapp.azure.com` | Various default pages | Conditional — modern Azure requires domain verification |
| Fastly | CNAME to Fastly edge | `Fastly error: unknown domain` | Conditional |
| Shopify | `myshopify.com` | `Sorry, this shop is currently unavailable` | Conditional — custom domain verification |
| Zendesk | `zendesk.com` | `Help Center Closed` | Conditional |
| Surge.sh | `surge.sh` | `project not found` | Yes |
| Fly.io | `fly.dev` | `Fly.io default 404` | Conditional |

CNAME exists ≠ takeover possible. Only when the resource is unclaimed AND
claimable is it a finding [citation:6].

### Stage 4 — One HTTP GET, matched against the fingerprint

```bash
curl -s -o /tmp/r.html "https://sub.target.com/" -w '%{http_code}\n'
grep -E 'NoSuchBucket|There isn.t a GitHub Pages site|No such app' /tmp/r.html
```

- [ ] Match the exact fingerprint, not just the status code (404 alone is not proof) [citation:6].
- [ ] Include negative matchers to avoid false positives: exclude Host being an IP, exclude legitimate provider domains (`amazonaws.com`, `github.com`) [citation:6].

## Phase 1 — Manual validation (before claiming)

- [ ] `dig CNAME sub.target.com +short` — confirm the chain.
- [ ] `curl -i http://sub.target.com` — confirm the fingerprint.
- [ ] Confirm the resource is unclaimed on the provider (do not claim yet).
- [ ] For NS: `dig NS sub.target.com +short`; check if the nameserver domain is expired/available (`whois`).
- [ ] For MX: check if the mail service is deprovisioned.
- [ ] For wildcard: `dig A random1234567.target.com` — if it resolves, wildcard exists [citation:1].

Automated tools produce false positives. Validate each finding manually [citation:6].

## Phase 2 — Provider claim procedures (canary only)

<!-- Claim only with a benign canary. Do not claim a real production resource. -->
<!-- Clean up after proof (delete bucket/app/repo). -->

### AWS S3

```bash
# Extract bucket name from CNAME
BUCKET=$(dig +short CNAME sub.target.com | head -1 | sed 's/.s3.*//; s/.$//')

# Confirm dangling
curl -s "https://$sub.target.com/" | grep -i 'NoSuchBucket'

# Claim in the ORIGINAL region (bucket names are global, website endpoints are regional)
aws s3api create-bucket --bucket "$BUCKET" --region us-east-1
aws s3api put-public-access-block --bucket "$BUCKET" \
  --public-access-block-configuration BlockPublicAcls=false,IgnorePublicAcls=false,BlockPublicPolicy=false,RestrictPublicBuckets=false
aws s3 cp canary.html "s3://$BUCKET/index.html"

# Verify
curl -s "https://$sub.target.com/" | grep -i 'canary'
```

- [ ] Region matters: the website endpoint encodes the region.
- [ ] Recent deletion may block the name (cooldown) — try different regions.
- [ ] Cleanup: `aws s3 rb "s3://$BUCKET" --force`.

### GitHub Pages

```bash
# Confirm dangling
curl -s "https://sub.target.com/" | grep -i "There isn't a GitHub Pages site here"
```

- [ ] Create a GitHub repo.
- [ ] Add a `CNAME` file containing `sub.target.com`.
- [ ] Enable Pages in repo settings.
- [ ] GitHub domain verification: if the target has verified the domain (TXT record `_github-pages-challenge-USERNAME`), the takeover is blocked [citation:1]. Check:

```bash
dig _github-pages-challenge-target.target.com TXT +short
```

- [ ] If verified → not claimable → document as protected.

### Heroku

```bash
# Confirm dangling
curl -s "https://sub.target.com/" | grep -i "No such app"

# Claim
heroku create <app-name-from-cname>
heroku domains:add sub.target.com
```

- [ ] App names are globally unique; released on deletion.

### Netlify / Vercel / Fly.io

- [ ] Follow the provider's domain-claim flow.
- [ ] Verify the fingerprint first; some providers have added domain verification.

## Phase 3 — NS takeover (highest severity)

NS takeover means controlling the entire DNS zone for the subdomain.

### Detection

```bash
dig NS sub.target.com +short
# For each NS:
dig A ns1.example.com +short  # NXDOMAIN/SERVFAIL?
whois ns1.example.com          # expired/available?
```

- [ ] If the nameserver domain is expired/available → register it → full zone control.
- [ ] If the nameserver domain is active → no takeover.

### Impact

- [ ] Issue DV certificates via DNS-01 challenge.
- [ ] Modify SPF/DKIM/DMARC → send authenticated email as target.
- [ ] Full A/MX/TXT control for the delegated subdomain.

NS takeover is rare but far more severe than CNAME takeover. Report with high priority.

## Phase 4 — MX takeover (email interception)

- [ ] `dig MX target.com +short` — MX points to a deprovisioned mail service?
- [ ] Common scenario: expired Google Workspace / Microsoft 365 tenant → attacker creates a new tenant and claims the domain [citation:1].
- [ ] Impact: receive password reset emails, intercept sensitive communications.
- [ ] Only test on your own test tenant; do not intercept real user email.

## Phase 5 — Wildcard DNS

- [ ] `dig A random1234567.target.com` — if it resolves, wildcard exists [citation:1].
- [ ] If `*.target.com` has a wildcard CNAME to a claimable service → every undefined subdomain is vulnerable [citation:1].
- [ ] GitHub explicitly warns against wildcard DNS even with domain verification [citation:1].

## Phase 6 — Post-takeover impact assessment

Once a canary is served under `sub.target.com`:

- [ ] Cookie scope: does the parent domain set cookies with `Domain=.target.com`? → session hijacking.
- [ ] CORS: does the API trust `*.target.com`? → cross-origin data theft (cross-ref `cors`).
- [ ] CSP: does the app whitelist `*.target.com` in `script-src`? → XSS via taken-over subdomain.
- [ ] OAuth: does `redirect_uri` allow `sub.target.com`? → token theft.
- [ ] TLS: can you issue a cert for `sub.target.com`? (Let's Encrypt DNS-01 or HTTP-01).
- [ ] SPF subdomain takeover: if SPF includes `include:sub.target.com`, taking it over lets you modify its SPF TXT to authorize your mail server [citation:1].

Stop at the first impact proof. Do not chain further without explicit approval.

## High-value signals

- CNAME → NXDOMAIN target (highest confidence, zero packets to target) [citation:1].
- CNAME → provider + exact fingerprint match (S3 `NoSuchBucket`, GitHub Pages, Heroku `No such app`).
- NS delegation to an expired nameserver domain.
- MX pointing to a deprovisioned mail tenant.
- Wildcard CNAME to a third-party service.
- Resource is unclaimed AND claimable (confirmed by a benign canary).
- Post-takeover: parent cookies, CORS trust, CSP whitelist, OAuth redirect allowlist.

## Evidence

- Full CNAME chain (not just the endpoint) [citation:1].
- DNS answer classification (`NXDOMAIN` / `NODATA` / `SERVFAIL`).
- HTTP response with exact fingerprint match.
- Provider confirmation that the resource is unclaimed (screenshot of the claim flow, not the actual claim).
- Benign canary served under `sub.target.com` (proof of control).
- Cleanup confirmation (bucket/app/repo deleted).
- Post-takeover impact evidence (cookie scope, CORS header, CSP directive).
- One-sentence impact statement and stop point.
- Redact cookies, tokens, PII; keep raw locally.

## False positives

- CNAME exists but resource is active (403 from S3 means the bucket exists and is private — not vulnerable) [citation:6].
- GitHub Pages domain is verified (TXT record present) → takeover blocked [citation:1].
- CloudFront requires a trusted TLS certificate for the alternate domain — a deleted distribution alone is not claimable [citation:1].
- Modern Azure requires domain verification for custom domains.
- Provider returned a default parking page but the resource is still owned.
- 404 alone is not proof — match the exact fingerprint [citation:6].
- CNAME target is a subdomain of an active provider with its own claim process (check that process).
- Wildcard DNS exists but points to a provider that requires domain verification.

## Learning engine hooks (optional, recommended)

- `during_testing` signals: `dangling_cname`, `dangling_nxdomain`,
  `fingerprint_matched`, `resource_unclaimed`, `resource_claimable`,
  `github_domain_verified`, `ns_delegation_expired`, `mx_tenant_expired`,
  `wildcard_dns_present`, `canary_served`, `parent_cookie_scope`,
  `cors_trusts_subdomain`, `csp_whitelists_subdomain`.
- `after_finding` severity calibrated by `prioritization.md`; non-confirmed capped at P2.

## Promotion & FP gate

- Never promote past `OBSERVATION` without reproducing twice from a clean session.
- Apply the ten-question FP gate in `prioritization.md` §17.3 before any report.
- Stop at the first confirmed claimable resource with canary proof.
- No destructive claims: do not claim a real production resource; use a canary and clean up.
- No high-volume enumeration; bounded and logged.
- CNAME exists ≠ takeover possible. Only claimable + unclaimed is a finding [citation:6].

## Reporting

Describe the subdomain, the full DNS chain, the provider, the fingerprint, and
the claim mechanism. Include: full CNAME chain, DNS classification, exact
fingerprint match, provider claimability confirmation, benign canary proof, and
cleanup confirmation. For NS/MX, state the zone/email impact. For post-takeover,
state the boundary crossed (cookies, CORS, CSP, OAuth, TLS). Recommend: remove
DNS records during decommissioning, monitor CNAME targets for NXDOMAIN, verify
domains on GitHub Pages, avoid wildcard CNAMEs to third-party services, and
implement Certificate Transparency monitoring.
