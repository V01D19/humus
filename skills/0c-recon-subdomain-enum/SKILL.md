---
name: recon-subdomain-enum
description: Enumerate subdomains for an in-scope target using crt.sh, Chaos API, subfinder, and assetfinder, deduplicated into recon/$TARGET/subdomains.txt. Use when starting recon on a new target or when asked to find subdomains, enumerate DNS names, or map a domain's footprint. First step of the recon pipeline — run before recon-live-hosts.
---

# Subdomain Enumeration

Passive-only subdomain discovery. No requests are sent to the target itself — every source here is a third-party index, so this step is safe to run before scope is fully confirmed on the target's own infrastructure. Still confirm the root domain itself is in scope before using the results.

## Prerequisites

```bash
which subfinder assetfinder jq curl || echo "[!] missing tool — install via install_tools.sh, or skip that source below"
```

Optional but recommended: a Chaos API key (free at chaos.projectdiscovery.io).

```bash
export CHAOS_API_KEY="your-key-here"   # skip Step 2 below if unset
```

## Run

```bash
TARGET="target.com"                 # the authorized in-scope root domain
RECON_DIR="recon/$TARGET"
mkdir -p "$RECON_DIR"
OUT="$RECON_DIR/subdomains.txt"
: > "$OUT"

# 1. crt.sh — certificate transparency, no API key needed
curl -s "https://crt.sh/?q=%.${TARGET}&output=json" \
  | jq -r '.[].name_value' 2>/dev/null \
  | sed 's/\*\.//g' \
  | sort -u >> "$OUT"
echo "[+] crt.sh: $(wc -l < "$OUT") so far"

# 2. Chaos API (ProjectDiscovery) — skip if no key
if [ -n "$CHAOS_API_KEY" ]; then
  curl -s "https://dns.projectdiscovery.io/dns/$TARGET/subdomains" \
    -H "Authorization: $CHAOS_API_KEY" \
    | jq -r '.[]' 2>/dev/null | sed "s/\$/.${TARGET}/" >> "$OUT"
fi

# 3. subfinder (passive, multi-source) + assetfinder
subfinder -d "$TARGET" -silent >> "$OUT" 2>/dev/null
assetfinder --subs-only "$TARGET" >> "$OUT" 2>/dev/null

# Dedup + sanity filter (drop blank lines and anything not a hostname of $TARGET)
sort -u "$OUT" -o "$OUT"
grep -E "(^|\.)${TARGET//./\\.}\$" "$OUT" > "${OUT}.clean" && mv "${OUT}.clean" "$OUT"

echo "[+] Total unique subdomains: $(wc -l < "$OUT")"
```

## Output

`recon/$TARGET/subdomains.txt` — one hostname per line, deduplicated, filtered to the target domain. This is the sole input to **recon-live-hosts**.

## Notes

- Each source is best-effort: if `subfinder` or `assetfinder` is missing, the script still runs on whatever sources are present rather than failing — note which sources actually ran when reporting coverage.
- subfinder picks up more sources (VirusTotal, SecurityTrails, Censys, Shodan) if `~/.config/subfinder/config.yaml` has API keys configured; this is a one-time setup, not part of this skill.
- If the result count looks thin (under ~10 for a large org), that's a signal to double check the Chaos key and subfinder config before concluding the attack surface is actually small.
