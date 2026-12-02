---
description: Passive OSINT collection via osint-agent and osint-discovery; no search-engine dorking.
agent: build
---

# /osint — Passive OSINT Collection

Target or notes:
$ARGUMENTS

Use the `osint-agent` workflow and load the `osint-discovery` skill. Follow its
phases and evidence contract.

1. Preflight with `--mode osint`.
2. Define the intelligence requirement and the starting data point.
3. Query keyless passive APIs only: `crt.sh` JSON, Wayback CDX, DNS/CNAME/WHOIS/RDAP, TLS SANs, and public docs the app already references.
4. Do **NOT** use search-engine query UIs (Google Search, Bing, GitHub search, Shodan) or dork operators. Do **NOT** use API-key services.
5. 60-second timeout per source, no retries. On 403/429/CAPTCHA/consent: record the block and stop that source.
6. Require two independent sources before confirming a result.
7. Redact secrets and never authenticate with found credentials.
8. Save queries and results under `notes/osint.md`.
9. Escalate only live, in-scope, sensitive exposures.

Do not bypass rate limits or consent walls. Do not switch to a browser to work around a blocked search engine.
