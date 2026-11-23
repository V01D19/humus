---
name: recon-url-discovery
description: Build a full URL list for a target by crawling live hosts (katana) and pulling historical URLs (waybackurls, gau), deduplicated into recon/$TARGET/urls.txt. Use after recon-live-hosts, or when asked to crawl a site, find historical/archived URLs, or build a URL corpus for later triage. Feeds recon-surface-triage, recon-js-analysis, and recon-dir-fuzzing.
---

# URL Discovery (Crawl + Historical)

Combines a live crawl with archived-URL sources so the URL list includes both what's currently linked and what used to exist (old API versions, removed debug endpoints, deprecated params are disproportionately useful for bugs).

## Prerequisites

```bash
which katana waybackurls gau || echo "[!] missing one or more — script skips absent tools"
```

Input: `recon/$TARGET/live-hosts.txt` (from **recon-live-hosts**).

## Run

```bash
TARGET="target.com"
RECON_DIR="recon/$TARGET"
IN="$RECON_DIR/live-hosts.txt"
OUT="$RECON_DIR/urls.txt"
: > "$OUT"

# 1. Active crawl of confirmed-live hosts (depth 3, follows JS-discovered endpoints)
awk '{print $1}' "$IN" | katana -d 3 -jc -kf all -silent 2>/dev/null >> "$OUT"
echo "[+] katana: $(wc -l < "$OUT") URLs so far"

# 2. Historical URLs — these are the ones a live crawl will never find
echo "$TARGET" | waybackurls 2>/dev/null >> "$OUT"
gau "$TARGET" --subs 2>/dev/null >> "$OUT"

# Dedup and scope-filter to the target
sort -u "$OUT" -o "$OUT"
grep -E "^https?://([a-z0-9-]+\.)*${TARGET//./\\.}" "$OUT" > "${OUT}.clean" && mv "${OUT}.clean" "$OUT"

echo "[+] Total unique URLs: $(wc -l < "$OUT")"
```

## Output

`recon/$TARGET/urls.txt` — deduplicated, scope-filtered URL list. Feeds **recon-surface-triage**, **recon-js-analysis**, **recon-dir-fuzzing** (as a seed for mutation-based fuzzing), and **recon-source-disclosure**.

## Notes

- Historical sources (wayback, gau) often return URLs for infrastructure that's since been decommissioned — expect some dead links in the list; that's normal and gets filtered out naturally when later steps probe liveness.
- `-kf all` on katana follows known-file extensions (JS, JSON, etc.), which matters for feeding **recon-js-analysis** — don't drop that flag to save time.
- If none of the three tools are installed, this step produces an empty list; recon can still continue with just `live-hosts.txt`, but surface triage and JS analysis will have nothing to work from.
