---
name: recon-nuclei-sweep
description: Run a nuclei template sweep (medium/high/critical severity) against a target's live hosts and save results to recon/$TARGET/nuclei.txt. Use after recon-live-hosts, or whenever asked to scan a target for known vulnerabilities or CVEs with nuclei. A quick way to surface low-effort, high-confidence findings before manual hunting.
---

# Nuclei Vulnerability Sweep

A template-based scan for known vulnerability patterns and misconfigurations. Cheap to run, so it belongs early in recon — a hit here can save hours of manual hunting, and a clean scan doesn't mean the target is safe, just that known patterns didn't match.

## Prerequisites

```bash
which nuclei || echo "[!] install nuclei (ProjectDiscovery) first"
nuclei -update-templates   # run weekly — stale templates miss recent CVEs
```

Input: `recon/$TARGET/live-hosts.txt` (from **recon-live-hosts**).

## Run

```bash
TARGET="target.com"
RECON_DIR="recon/$TARGET"
IN="$RECON_DIR/live-hosts.txt"
OUT="$RECON_DIR/nuclei.txt"

awk '{print $1}' "$IN" | nuclei \
  -t ~/nuclei-templates/ \
  -severity critical,high,medium \
  -silent \
  -o "$OUT"

echo "[+] Findings: $(wc -l < "$OUT" 2>/dev/null || echo 0)"
```

For the exposure/disclosure template pack specifically (used by **recon-source-disclosure**):

```bash
nuclei -l "$IN" -tags exposure,config,git,backup -severity info,low,medium,high -o "$RECON_DIR/exposure.txt"
```

## Output

`recon/$TARGET/nuclei.txt` — one finding per matched template, with severity and matched URL. Treat every hit as a lead, not a confirmed bug: validate manually (see the triage-validation skill, if available) before reporting.

## Notes

- Scope the sweep to severities that matter for reporting; `info` and `low` findings from the main sweep are rarely worth chasing on their own (the separate `exposure` tag run above is the exception, since those are precursors to real findings).
- Auth headers configured once (session cookie, bearer token) carry through to nuclei automatically if set via `-H` — needed for findings behind authentication.
- A 0-finding sweep against a well-known CMS or framework is itself informative: it suggests the target is patched or heavily customized, and manual testing should focus on business logic rather than known CVEs.
