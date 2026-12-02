---
id: recon-methodology
name: Recon Methodology
description: "Scope validation, target modeling, passive and active surface discovery, baseline capture and evidence discipline."
aliases: [recon, methodology, foundation, scope]
triggers: [recon, methodology, scope, mapping, osint, baseline, subdomain enumeration, url discovery, js analysis]
route: foundation
---

# Recon Methodology

The foundation playbook. Every session starts here, even when a specialist skill
is already obvious.

<!-- Authority: AGENTS.md > prioritization.md > this skill. Do not weaken scope, evidence or FP gates. -->
<!-- Passive steps are safe in /osint. Active steps require /hunt or /recon scope confirmation. -->
<!-- Tool watchdog rule applies: any tool running > 5 minutes triggers the check below. -->

## When to use

- At the start of every authorized session.
- Before switching targets, roles or account tiers.
- Whenever scope, ownership or impact is unclear.
- Before any specialist skill (IDOR, SSRF, 2FA, 403-bypass, SQLi, XSS, …).

## Preconditions

1. Written authorization and an explicit scope list.
2. A recorded root domain and allowed subdomain patterns.
3. `runtime_preflight.py` passed and created the testing tree.
4. Two accounts you control (for later cross-account skills).
5. Tool inventory checked: what is installed, what is missing. Record gaps.

## Tool watchdog (mandatory rule)

Any command or tool that runs **more than 5 minutes** triggers this check:

1. **Is it still producing output?** Inspect the log file, stdout, and process state
   (`ps -o pid,etime,pcpu,pmem,cmd -p <pid>`, `strace -p <pid>` briefly, `lsof -p <pid>`).
2. **Is it stuck?** No new lines in the last 60 seconds, CPU ~0%, network idle.
3. **Ask the user before killing.** Never silently `kill -9` a long-running tool.
   Report: elapsed time, last output line, suspected cause, and the exact kill command.
4. **On approval**, `SIGTERM` first, wait 10s, then `SIGKILL`.
5. **Record in `notes/session-bootstrap.md`**: tool, start UTC, kill UTC, reason, evidence path.

Applies to `subfinder`, `amass`, `ffuf`, `nuclei`, `katana`, `gospider`,
`kiterunner`, `dirsearch`, `feroxbuster`, `trufflehog`, and anything else.

## Phase 0 — Scope and baseline

- [ ] Re-read the program scope and out-of-scope list.
- [ ] Record exact target, protocol, port, account tier in `notes/`.
- [ ] Capture a baseline request/response for every entry point.
- [ ] Map technologies, frameworks, auth boundaries, data flows.
- [ ] List hypotheses as `candidate` findings; do not call them vulnerabilities.
- [ ] Choose the smallest safe test that raises or lowers each hypothesis.
- [ ] Save raw requests/responses and screenshots before interpreting them.

## Phase 1 — Passive subdomain enumeration (safe in /osint)

<!-- No traffic to the target. All sources are third-party or cached. -->

- [ ] Confirm wildcard scope rules and excluded hosts before merging results.
- [ ] Prefer passive sources first; active resolution must stay inside scope.
- [ ] `subfinder -d <root> -all -recursive -o subs_subfinder.txt`
- [ ] `assetfinder --subs-only <root> | sort -u > subs_assetfinder.txt`
- [ ] `amass enum -passive -d <root> -o subs_amass.txt`
- [ ] `findomain -t <root> -u subs_findomain.txt`
- [ ] `chaos -d <root> -o subs_chaos.txt` (with `PDCP_API_KEY`)
- [ ] `github-subdomains -d <root> -t <token> -o subs_github.txt`
- [ ] `curl -s "https://crt.sh/?q=%25.<root>&output=json" | jq -r '.[].name_value' | sed 's/\*\.//g' | sort -u > subs_crtsh.txt`
- [ ] `alterx` for permutations (bounded, logged)
- [ ] Third-party: `securitytrails`, `shrewdeye`, `subdomainfinder.c99.nl`, `netlas`,
      `urlscan`, `otx.alienvault`, `censys`, `virustotal`, `favihash`, `bgp.he.net`,
      `shodan`, `dnslytics`, `viewdns` — **read-only**, no target traffic
- [ ] Merge: `cat subs_*.txt | sort -u | anew all_subs.txt`

## Phase 2 — Active resolution (requires scope confirmation)

<!-- Active: sends DNS to resolvers, may hit the target. Only in /hunt or /recon. -->

- [ ] `dnsx -silent -l all_subs.txt -resp -o resolved.txt`
- [ ] `shuffledns -d <root> -list all_subs.txt -r resolvers.txt -mode resolve -o resolved.txt`
- [ ] `puredns resolve all_subs.txt -r resolvers.txt --rate-limit 500 -w resolved.txt`
- [ ] `httpx -l resolved.txt -silent -status-code -tech-detect -title -sc -location -td -cl -probe -o live.txt`
- [ ] Tag each live host: `200 / 301 / 302 / 401 / 403 / 404 / 500`
- [ ] **404 → wayback + fuzz** (specialist skill: `403-bypass`, `web-app-mapping`)
- [ ] **403 → 403-bypass skill**
- [ ] Store raw output under `subdomains/` and a deduplicated list under `urls/`.
- [ ] Compare discovered hosts with the program's declared scope; add a scope
      citation for every host that will be tested further.

### False positives (subdomain discovery)

- Wildcard DNS answering for random labels — verify with
  `dig A random1234567.<root>`; a wildcard answer is not a host.
- CDN edge names that resolve to the same application.
- Historical certificate-transparency names that no longer resolve.
- A dangling CNAME or unclaimed bucket is a **lead for `subdomain-takeover`**,
  not a takeover until claimability and a benign canary are proven.
- Scope alone is not a vulnerability: report a discovered host only when it
  creates a concrete security impact.

## Phase 3 — Subdomain & vhost fuzzing (bounded)

- [ ] `ffuf -u https://FUZZ.<root> -w <dns-wordlist> -mc 200,301,302,401,403 -rate <N>`
- [ ] `ffuf -u https://<root> -w <wordlist> -H "Host: FUZZ.<root>" -mc 200,301,302,401,403`
- [ ] `ffuf -u https://FUZZ-<root> -w <wordlist>` (prefix pattern)
- [ ] `ffuf -u https://<root> -H "Host: <candidate>"` (vhost enum on one IP)
- [ ] Bounded wordlists only (SECLISTS top 5k/110k, best-dns-wordlist), rate-limited
- [ ] Log every batch: wordlist, rate, threads, duration, hits

## Phase 4 — Infrastructure and ownership

- [ ] `bgp.he.net` for ASN, CIDR, owning org
- [ ] `asnmap -a AS<num>`
- [ ] `whois -h whois.radb.net AS<num>`
- [ ] `dnsx -ptr` on known CIDRs (reverse DNS)
- [ ] `hakrevdns -d <root> -R resolvers.txt`
- [ ] `naabu -list live.txt -p - -rate 2000 -o ports.txt`
- [ ] `nmap -iL live.txt -T4 -Pn -sV` (only on in-scope hosts)

## Phase 5 — URL discovery (passive + active)

<!-- Passive: wayback/gau (cached). Active: katana/gospider/hakrawler (hits target). -->

- [ ] `cat live.txt | waybackurls > urls_wayback.txt` (passive)
- [ ] `waymore -i live.txt -mode U -l 1000 -from 2021 -oU urls_waymore.txt`
- [ ] `cat live.txt | gau --threads 50 > urls_gau.txt` (passive)
- [ ] `gauplus -t 50 -random-agent < live.txt > urls_gauplus.txt`
- [ ] `katana -u live.txt -jc -kf all -d 5 -headless -fx -aff -fs rdn -f url -silent > urls_katana.txt` (active)
- [ ] `gospider -S live.txt -t 20 -d 3 --js --sitemap --robots -o urls_gospider.txt` (active)
- [ ] `hakrawler -subs -u -insecure < live.txt > urls_hakrawler.txt` (active)
- [ ] `paramspider -d <root> -o urls_paramspider.txt`
- [ ] `x8 -u live.txt -o urls_x8.txt`
- [ ] Merge: `cat urls_*.txt | anew all_urls.txt`
- [ ] Filter live: `cat all_urls.txt | httpx -status-code -content-length -silent > live_urls.txt`

## Phase 6 — Interesting target extraction (grep pass)

- [ ] JS: `grep -Ei "\.js(\?|$)" all_urls.txt | anew js_urls.txt`
- [ ] Backend: `grep -Ei "\.(php|asp|aspx|jsp|cfm|cgi)(\?|$)" | anew backend.txt`
- [ ] API: `grep -Ei "\.(json|xml|graphql|gql)(\?|$)" | anew api_urls.txt`
- [ ] Login: `grep -Ei "login|signin|auth|oauth|reset|password" | anew login_flows.txt`
- [ ] Upload: `grep -Ei "upload|file|download|image|media" | anew uploads.txt`
- [ ] Admin: `grep -Ei "admin|dashboard|internal|manage" | anew admin_panels.txt`
- [ ] Sensitive: `grep -Ei "\.(env|bak|config|sql|log)(\?|$)" | anew sensitive_files.txt`
- [ ] IDOR targets: `grep -Ei "[0-9]{2,}" | anew idor_targets.txt`
- [ ] Params: `grep "=" all_urls.txt | qsreplace "FUZZ" | anew param_urls.txt`
- [ ] Redirect/callback: `grep -Ei "redirect|callback|url=|r=|u=|goto=|return=|dest=" | anew redirects.txt`
- [ ] Cloud: `grep -Ei "aws|s3|bucket|gcp|azure|vault|token|apikey|secret" | anew cloud_hints.txt`

## Phase 7 — JavaScript analysis

- [ ] `cat all_urls.txt | subjs | anew js_urls.txt`
- [ ] `cat js_urls.txt | mantra` (endpoint/secret extraction)
- [ ] `cat js_urls.txt | jsecret`
- [ ] `cat js_urls.txt | xargs -P 20 -I {} jsleak -s -l -k -e {} >> jsleak.txt`
- [ ] `python3 linkfinder.py -i js_urls.txt -o js_endpoints.txt`
- [ ] `grep -E "api[_-]?key|token|secret|password|Bearer" js_files/*.js`
- [ ] `lazyegg` on each JS URL (bounded)
- [ ] Note: **no secret is copied to notes/memory** — only the path + first 6 chars + redaction marker.

## Phase 8 — Secret discovery (bounded, no exfil)

- [ ] `trufflehog filesystem <local_js_dir> --json > trufflehog.json`
- [ ] `trufflehog github --org=<org> --results=verified` (passive, public only)
- [ ] Never copy verified secrets verbatim; stop at first hit; report to program.

## Phase 9 — Directory, file, param, API discovery (bounded)

- [ ] `feroxbuster -u <live_host> -w <wordlist> -t 50 -k -d 2 -e php,html,json,js,log,txt,bak,old,zip,tar,gz` (bounded)
- [ ] `gobuster dir -u <live_host> -w <wordlist> -k` (bounded)
- [ ] `dirsearch -u <live_host> -i 200,204,301,302,307,308,401,403 -e php,asp,aspx,jsp,json,xml,txt,bak,zip,old` (bounded)
- [ ] `bfac --url <live_host> --detection-technique all --level 2 --exclude-status-codes 404,500` (backup file check, bounded)
- [ ] `arjun -i php_urls.txt -o arjun.json` (hidden params, bounded)
- [ ] `paramspider`, `x8` already in Phase 5
- [ ] `kiterunner scan <api_host> -A=apiroutes-<date>:10000 -x 8 -j 15` (bounded)
- [ ] `nuclei -l live.txt -t exposures/ -o nuclei_exposures.txt` (templates only, bounded)
- [ ] Every tool: log wordlist, threads, rate, duration; watchdog applies.

## Phase 10 — Passive OSINT (safe in /osint)

- [ ] Load `osint-discovery` and follow its preparation, people, organization,
      geospatial and technical phases.
- [ ] Query only keyless passive APIs: `crt.sh` JSON, Wayback CDX,
      DNS/CNAME/WHOIS/RDAP, TLS SANs.
- [ ] Correlate with two independent sources before trusting a hit.
- [ ] No search-engine dorking, no API-key services, no target traffic.
- [ ] 60-second timeout per source; on 403/429/CAPTCHA/consent, record and stop.

## Phase 11 — Prioritization and routing

- [ ] Score each hypothesis with `prioritization.md` (P1–P4).
- [ ] Route to specialist skill: `idor-access-control`, `2fa-bypass`, `403-bypass`,
      `sql-injection`, `reflected-xss`, `stored-xss`, `dom-xss`, `blind-xss`, `ssrf`, `xxe`, `file-upload`, `api-testing`,
      `cloud-storage-exposure`, `csrf`, `cors`, `clickjacking`, `business-logic`.
- [ ] Update `notes/MINDMAP.md` and `notes/chain-board.md`.

## Signals that raise priority

- Authentication or authorization boundary in the path.
- User-controlled data reaching a dangerous sink.
- Multi-tenant object identifiers or privileged workflows.
- Publicly exposed admin, debug or storage surfaces.
- Test/staging subdomain running older code.
- Host serving a different application or admin panel.
- Dangling cloud CNAME or unclaimed bucket reference (route to `subdomain-takeover`).
- Certificate names that reveal internal-only services.
- API version drift (v1 vs v3).
- Verified secret reachable from a public artifact.

## Evidence discipline

- One directory per hypothesis under `evidence/`.
- Redact secrets and third-party data; keep raw locally.
- Keep request/response pairs reproducible with the same account state.
- For subdomain discovery: record the command, timestamp, source and full output,
  plus a screenshot of the landing page and response headers for each host that
  will be tested further.
- Never modify or delete target data to prove impact.
- Stop at the first sensitive record; do not enumerate further.

## Exit criteria

- Surface map exists (`notes/MINDMAP.md`).
- Hypotheses scored and routed to specialist skills.
- Open questions and blockers recorded in `CONTEXT_LEDGER.md`.
- Tool watchdog events (if any) recorded in `notes/session-bootstrap.md`.
- `before_recon()` recall applied; priority and skills attached.
