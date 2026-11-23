---
name: recon-dir-fuzzing
description: Fuzz directories, API paths, and ID parameters on a live host using ffuf, writing hits to recon/$TARGET/ffuf-dirs.json. Use after recon-live-hosts, or whenever asked to brute-force directories, discover hidden API endpoints, or fuzz a numeric ID parameter for IDOR.
---

# Directory & Parameter Fuzzing

Active content discovery against a confirmed live host — finds paths that aren't linked anywhere and so never showed up in crawling or historical URLs. More intrusive than passive recon: respect program rate limits and the scope's fuzzing rules before running this.

## Prerequisites

```bash
which ffuf || echo "[!] install ffuf first"
ls ~/wordlists/common.txt ~/wordlists/api-endpoints.txt 2>/dev/null || echo "[!] use SecLists if these aren't present"
```

Input: a confirmed live host from `recon/$TARGET/live-hosts.txt` (from **recon-live-hosts**).

## Run

```bash
TARGET="target.com"
RECON_DIR="recon/$TARGET"
HOST="https://$TARGET"   # pick the specific live host to fuzz

# Directory discovery
ffuf -u "$HOST/FUZZ" \
     -w ~/wordlists/common.txt \
     -mc 200,201,204,301,302,307,401,403 \
     -ac -t 40 \
     -o "$RECON_DIR/ffuf-dirs.json"

# API endpoint discovery
ffuf -u "$HOST/api/FUZZ" \
     -w ~/wordlists/api-endpoints.txt \
     -mc 200,201,204,301,302 \
     -ac -t 20 \
     -o "$RECON_DIR/ffuf-api.json"
```

IDOR fuzzing against a numeric ID parameter, authenticated (`req.txt` is a raw HTTP request file with your session's `Authorization` header already in it):

```bash
ffuf -request "$RECON_DIR/req.txt" \
     -request-proto https \
     -w <(seq 1 10000) \
     -fc 404 \
     -ac -t 10 \
     -o "$RECON_DIR/ffuf-idor.json"
```

## Output

`recon/$TARGET/ffuf-dirs.json`, `ffuf-api.json`, `ffuf-idor.json` — ffuf's JSON report format, one object per match.

## Notes

- `-ac` (auto-calibrate) filters out false-positive matches from a host that returns 200 for everything — always keep it on for directory/API fuzzing.
- Start thread count (`-t`) conservative and raise it only if the program's rate-limit rules allow; an aggressive fuzz is the easiest way to get banned from a program (rule: never go out of scope, and this includes rate).
- IDOR fuzzing against a sequential ID range only tells you a resource with that ID *exists and is reachable* — confirm it belongs to another user/tenant before calling it a finding.
- For large list fuzzing, prefer the matching SecLists wordlist (`Discovery/Web-Content/`) over a hand-rolled list — better coverage, already deduplicated.
