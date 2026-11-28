---
description: Generate and execute safe OSINT/dork queries.
agent: build
---

# Autonomous Dorking

Target or notes:
$ARGUMENTS

1. Preflight with `--mode dorking`.
2. Build queries from the root domain, product names and error strings.
3. Search certificate transparency, code hosts, document stores and paste sites.
4. Verify ownership and scope for every hit.
5. Redact secrets and never authenticate with found credentials.
6. Save queries and results under `notes/dorking.md`.
7. Escalate only live, in-scope, sensitive exposures.

Search engines may rate-limit; pace requests and do not bypass controls.
