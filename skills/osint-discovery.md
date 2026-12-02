---
id: osint-discovery
name: OSINT Discovery
description: "Passive open-source intelligence using free, keyless tools and public sources: preparation, collection, correlation, analysis and reporting — no dorking, no API-key services."
aliases: [osint, open-source-intelligence, osint-discovery]
triggers: [osint, open source intelligence, passive recon, public source, keyless osint, people search, email lookup, username lookup]
route: recon
---

# OSINT Discovery

<!-- Authority: AGENTS.md > prioritization.md > this skill. Do not weaken scope, evidence or FP gates. -->
<!-- OSINT is passive: no traffic to the target's own infrastructure unless explicitly stated. -->
<!-- Free and keyless tools only. No Shodan, Censys, VirusTotal, HIBP, SecurityTrails or any API-key service. -->
<!-- No dorking: search-engine operators are out of scope for this skill. -->
<!-- Stop at discovery. Do not authenticate with found credentials, do not access private data. -->
<!-- Tool watchdog applies: any collector / enumerator > 5 minutes triggers the check below. -->

## When to use

You need to expand knowledge about a target from **public sources only**, without
touching the target's infrastructure.

Also use when:

- You have one data point (email, username, domain, IP, person name, org name)
  and need pivots.
- You need to map an organization's public footprint before active recon.
- You need to verify a claim or entity using independent public sources.
- You need a passive precursor to `web-app-mapping` or `recon-methodology`.

Out of scope (load the listed skill):

- Search-engine dorking / operator queries → out of scope for this skill; use
  `recon-methodology` for general discovery
- Active scanning / traffic to the target → `recon-methodology`
- API-key services (Shodan, Censys, VirusTotal, HIBP, SecurityTrails) → not in
  this skill
- Credential validation / login with found secrets → never

## Preconditions

- Scope confirmed by `runtime_preflight.py` with explicit `--scope` patterns.
- One or more starting data points: email, username, domain, IP, phone, person
  name, org name.
- The local evidence store already in use (task folder, notes, proxy project) —
  do not mint a new tree.
- A safe environment (browser with privacy extensions, VPN/Tor if policy allows).
- Stop condition written: first confirmed pivot or first sensitive exposure,
  then stop.
- Tool watchdog armed (see below).

## Tool watchdog (mandatory rule)

Any command running **more than 5 minutes** triggers:

1. Is it producing output? Inspect log, stdout,
   `ps -o pid,etime,pcpu,pmem,cmd -p <pid>`, `lsof -p <pid>`.
2. Is it stuck? No new lines in 60s, CPU ~0%, network idle.
3. **Ask the user before killing.** Report: elapsed, last output line, suspected
   cause, exact kill command.
4. On approval: `SIGTERM`, wait 10s, then `SIGKILL`.
5. Record in `notes/session-bootstrap.md`: tool, start UTC, kill UTC, reason,
   evidence path.

Applies to `sherlock`, `maigret`, `holehe`, `theHarvester`, `trident`,
`subfinder` (passive mode), crawlers.

## Phase 0 — Preparation (from the OSINT checklist)

### Define objectives

- [ ] Clarify the target: person, organization, event, or technical system.
- [ ] Set scope: time frame, geography, data types.
- [ ] Write the **intelligence requirement** (one sentence): what question must
      be answered?

### Legal and ethical compliance

- [ ] Review applicable laws (GDPR, CCPA, CFAA, local).
- [ ] Avoid ToS violations (no scraping restricted sites).
- [ ] No doxxing, harassment, or unauthorized access.
- [ ] Data minimization: collect only what is necessary for the requirement.
- [ ] Purpose limitation: stay on the stated objective.

### Tools and resources

- [ ] Free, keyless tools only (see Phase 1–5 tables).
- [ ] Bookmark public databases: WHOIS, RDAP, OpenCorporates, national
      registries, court records.

### Secure environment

- [ ] VPN / Tor / privacy browser if policy allows.
- [ ] Isolated VM for sensitive lookups.
- [ ] Pseudonyms / burner emails where interaction is unavoidable (avoid direct
      interaction).

## Phase 1 — People (from the OSINT checklist)

### Social media and username

| Tool | What it finds | Key required? | Notes |
| --- | --- | --- | --- |
| **Sherlock** | Username across many platforms | No | Local binary |
| **Maigret** | Deep username profiling (3,000+ sites) | No | Local binary |
| **WhatsMyName Web** | Username across sites | No | Web-based |
| **Namechk** | Username availability | No | Web-based |
| **Social Searcher** | Social media mentions | No | Web-based |

- [ ] Run username lookup across platforms.
- [ ] Correlate profiles by bio, avatar, linked accounts.
- [ ] Note platform, URL, timestamp, and any self-declared identity.

### Email and phone

| Tool | What it finds | Key required? | Notes |
| --- | --- | --- | --- |
| **Holehe** | Accounts tied to an email | No | Noisy; local binary |
| **PhoneInfoga** | Carrier and country | No | Unverified output |
| **Truecaller / Whitepages** | Reverse phone lookup | No | Web-based; policy-dependent |

- [ ] Holehe: list accounts tied to the email.
- [ ] Phone: carrier / country (treat as unverified).
- [ ] Cross-reference email ↔ username ↔ phone.

### Public records

- [ ] Court documents (PACER, local courts).
- [ ] Property records.
- [ ] Voter registrations (where public).
- [ ] Genealogy sites (Ancestry, FamilySearch).

> Public records are jurisdiction-dependent. Do not assume availability.

## Phase 2 — Organizations (from the OSINT checklist)

### Financial and legal

- [ ] SEC filings (EDGAR) — public, keyless.
- [ ] Business registries (OpenCorporates) — public, keyless.
- [ ] Sanctions lists (OFAC, OpenSanctions) — public, keyless.

### Employee data

- [ ] LinkedIn employees (public profiles only).
- [ ] GitHub repositories / org members (public).
- [ ] Conference speaker lists.

### News and media

- [ ] Google News, local outlets.
- [ ] Verify viral content (InVID, OSINT Collective).

## Phase 3 — Events and geospatial (from the OSINT checklist)

### Geospatial

- [ ] Google Earth / Sentinel Hub (public imagery).
- [ ] SunCalc (shadow analysis).
- [ ] Social media geotags (public only).
- [ ] EXIF data (ExifTool) — only on files you are authorized to analyze.

### Network analysis

- [ ] DNS records (MX, TXT, SPF) — passive lookups.
- [ ] Public DNS history (where free).
- [ ] `trident dns`, `trident asn`, `trident crtsh` (keyless) [citation:6].

## Phase 4 — Technical systems (from the OSINT checklist)

### Domains and DNS (keyless)

| Tool | What it finds | Key required? | Notes |
| --- | --- | --- | --- |
| **trident** | DNS, ASN, crt.sh, ThreatMiner, PGP | No | Single Go binary [citation:6] |
| **search_dns** (openosint) | A/AAAA/MX/NS/TXT/CNAME, SPF/DMARC/DKIM | No | Built-in [citation:1][citation:5] |
| **search_rdap** (openosint) | Registrar, dates, name servers | No | Keyless RDAP [citation:1] |
| **search_whois** (openosint) | WHOIS registration data | No | [citation:5] |
| **crt.sh** | Certificate transparency subdomains | No | Web/API [citation:6] |
| **Wayback Machine** | Historical snapshots | No | [citation:2] |

- [ ] DNS records (A, AAAA, MX, NS, TXT, CNAME).
- [ ] SPF / DMARC / DKIM alignment.
- [ ] RDAP / WHOIS registration data.
- [ ] Certificate transparency subdomains.
- [ ] Wayback snapshots of the target domain.

### IP and ASN (keyless)

- [ ] `trident asn <ip>` — ASN info [citation:6].
- [ ] `search_ip` (openosint) — geolocation, ASN, hostname (optional key for
      enhanced) [citation:5].

### Leaks and breaches

| Tool | What it finds | Key required? | Notes |
| --- | --- | --- | --- |
| **search_paste** (openosint) | Paste-site mentions | No | [citation:5] |
| **search_breach** (openosint) | Breaches for an email | Yes (HIBP) | **Out of scope for this skill** |
| **XposedOrNot** | Breach check | No | Mentioned as keyless alternative [citation:11] |
| **HaveIBeenPwned** | Breach check | Yes | **Out of scope** |

- [ ] Paste-site mentions (keyless).
- [ ] Breach check only via keyless alternatives.
- [ ] Never authenticate with found credentials.
- [ ] Record exposure with redacted sample.

### Keyless OSINT frameworks

| Tool | What it does | Key required? | Notes |
| --- | --- | --- | --- |
| **trident** | DNS, ASN, crt.sh, ThreatMiner, PGP | No | Single binary [citation:6] |
| **osint-mcp** | 26 tools; 15 keyless | Partial | MCP wrapper [citation:2] |
| **openosint** | 21 tools; passive by default | Partial | MCP server [citation:1][citation:5] |
| **Umbra** | Graph-first, 40 collectors, most keyless | No (most) | Provenance-backed graph [citation:10] |

> Use these as **helpers**, not oracles. Verify every output against a second
> source.

## Phase 5 — Correlation and analysis (from the OSINT checklist)

### Correlation

- [ ] Cross-reference data (email ↔ username ↔ phone ↔ profile).
- [ ] Use i2 or a graph tool for relationship mapping.
- [ ] Identify recurring entities across data points.

### Credibility assessment

- [ ] Check source reputation and bias.
- [ ] Timestamp verification (Wayback vs recent edit).
- [ ] Require **2–3 independent sources** before treating a finding as
      confirmed.
- [ ] Look for anomalies or inconsistencies in patterns/formats.

### Geospatial mapping

- [ ] Overlay data on maps (Google My Maps, QGIS) where relevant.

## Phase 6 — Reporting (from the OSINT checklist)

### Documentation

- [ ] Screenshots, archived pages (Wayback), source URLs.
- [ ] Structured report: executive summary, methodology, findings.
- [ ] Redact PII beyond what the requirement needs.

### Secure storage and sharing

- [ ] Encrypt files (VeraCrypt) if sensitive.
- [ ] Share via encrypted channels (Signal, ProtonMail) if needed.

### Post-investigation

- [ ] Review gaps (missed data sources).
- [ ] Securely delete unnecessary data (BleachBit).
- [ ] Set monitoring alerts (Google Alerts) for ongoing targets (optional).

## High-value signals

- A consistent identity across multiple platforms (email ↔ username ↔ profile).
- Organizational structure revealed by public employee data.
- Infrastructure ownership (domain → org) confirmed by RDAP + CT + public docs.
- Breach exposure confirmed by a keyless source and a second independent source.
- A leaked credential that is live and in scope (report exposure, never
  validate).
- Public documents naming internal hosts or third-party integrations.

## Evidence

- Exact query, tool, source URL, UTC timestamp.
- Redacted result snippet (first 6 chars of sensitive values).
- Second-source confirmation (URL + timestamp).
- For identity: the pivot chain (start → intermediate → confirmed).
- For infrastructure: RDAP/WHOIS record + CT log + public reference.
- One-sentence intelligence statement and stop point.
- Redact PII, tokens, credentials; keep raw locally.

## False positives

- Example keys, test fixtures, expired tokens.
- Public marketing documents that merely mention the brand.
- Mirrors or third-party sites outside scope.
- Username collision across platforms (same handle, different person).
- Breach hit from a stale dump with an old password.
- RDAP registrant redacted by policy (not a finding).
- Subdomain from CT that no longer resolves or is out of scope.
- Social media profile with the same name but different identity markers.
- Paste-site mention with no context (could be a different target).

## Learning engine hooks (optional, recommended)

- `during_testing` signals: `osint_email_pivot`, `osint_username_pivot`,
  `osint_domain_ownership`, `osint_breach_keyless`, `osint_paste_mention`,
  `osint_second_source_confirmed`, `osint_identity_correlated`,
  `osint_infrastructure_confirmed`.
- `after_finding` severity calibrated by `prioritization.md`; non-confirmed
  capped at P2.

## Promotion & FP gate

- Never promote past `OBSERVATION` without a **second independent source**.
- Apply the ten-question FP gate in `prioritization.md` §17.3 before any report.
- Stop at the first confirmed pivot or sensitive exposure.
- No authentication with found credentials; no access to private data.
- No high-volume scraping; bounded and logged.
- No API-key services (Shodan, Censys, VirusTotal, HIBP, SecurityTrails).
- No dorking / search-engine operator queries.
- Data minimization: collect only what the requirement needs.

## Reporting

State the intelligence requirement, the starting data point, the pivot chain, the
confirmed finding with two independent sources, and the impact. Include exact
queries, timestamps, and redacted snippets. Recommend remediation only if the
finding is an exposure (e.g., credential rotation, removal of public document,
privacy setting change). Never include unredacted PII.
