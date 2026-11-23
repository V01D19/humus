---
name: recon-live-hosts
description: Resolve a subdomain list to live, reachable web hosts using dnsx and httpx, capturing status code, title and detected tech per host into recon/$TARGET/live-hosts.txt. Use after recon-subdomain-enum, or whenever asked to find which hosts/subdomains are actually up. Second step of the recon pipeline — run before recon-url-discovery, recon-nuclei-sweep, recon-port-scan, or recon-dir-fuzzing.
---

# Live Host Discovery

Confirms which subdomains actually resolve and serve HTTP(S), and fingerprints each one in a single pass. This is the first step that sends requests to the target, so confirm the subdomain list is limited to in-scope assets before running it.

## Prerequisites

```bash
which dnsx httpx || echo "[!] install dnsx and httpx (ProjectDiscovery tools) before running this"
```

Input: `recon/$TARGET/subdomains.txt` (from **recon-subdomain-enum**). If that file doesn't exist, this skill can take a single host or a hand-written list instead.

## Run

```bash
TARGET="target.com"
RECON_DIR="recon/$TARGET"
IN="$RECON_DIR/subdomains.txt"
OUT="$RECON_DIR/live-hosts.txt"

# Out-of-scope guard: confirm every line still belongs to the target before probing
grep -vE "(^|\.)${TARGET//./\\.}\$" "$IN" && echo "[!] non-matching hosts above were excluded" 
grep -E "(^|\.)${TARGET//./\\.}\$" "$IN" > "${IN}.scoped"

# Resolve + probe in one pipeline: dnsx filters to resolvable names first,
# httpx then confirms a live HTTP(S) service and fingerprints it.
cat "${IN}.scoped" \
  | dnsx -silent \
  | httpx -silent -status-code -title -tech-detect -follow-redirects \
  | tee "$OUT"

echo "[+] Live hosts: $(wc -l < "$OUT") of $(wc -l < "${IN}.scoped") resolvable names"
```

## Output

`recon/$TARGET/live-hosts.txt` — one line per live host: `url [status-code] [title] [tech,stack,tags]`. Feeds **recon-url-discovery**, **recon-nuclei-sweep**, **recon-port-scan**, **recon-dir-fuzzing**, and **recon-tech-stack**.

## Notes

- A low live/resolved ratio (most names resolve but don't serve HTTP) usually means wildcard DNS or parked subdomains — not itself a finding, just filter them out before spending time on them.
- `-follow-redirects` surfaces the final live host behind redirects to apex/www, which matters for scoring tech-detect accurately.
- If `httpx` isn't installed, a minimal fallback is `curl -s -o /dev/null -w "%{http_code} %{url_effective}\n"` per host, but tech-detect and title extraction are lost — install httpx rather than relying on this long-term.
