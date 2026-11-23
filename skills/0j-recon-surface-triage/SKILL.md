---
name: recon-surface-triage
description: Classify a discovered URL list into bug-class candidate buckets (XSS, SSRF, IDOR, SQLi, redirects, LFI, RCE, CSS injection, API/admin/auth/upload paths) using gf patterns and targeted grep, written to recon/$TARGET/candidates/. Use after recon-url-discovery, or whenever asked to triage, prioritize, or classify a list of URLs by vulnerability class.
---

# Attack Surface Triage

Turns an undifferentiated URL list into ranked, bug-class-specific candidate lists, so manual testing starts on the highest-signal endpoints first rather than reading every URL cold.

## Prerequisites

```bash
which gf || echo "[!] install gf (https://github.com/tomnomnom/gf) and its patterns for the classification step below"
```

Input: `recon/$TARGET/urls.txt` (from **recon-url-discovery**).

## Run

```bash
TARGET="target.com"
RECON_DIR="recon/$TARGET"
IN="$RECON_DIR/urls.txt"
CAND="$RECON_DIR/candidates"
mkdir -p "$CAND"

# --- Manual grep classification (no gf dependency) ---
grep -E "[?&](id|user|file|path|url|redirect|next|src|token|key|api_key)=" "$IN" > "$CAND/interesting-params.txt"
grep -E "/api/|/v1/|/v2/|/v3/|/graphql|/rest/|/gql" "$IN" > "$CAND/api-endpoints.txt"
grep -E "upload|file|attachment|document|image|avatar|photo|media" "$IN" > "$CAND/uploads.txt"
grep -E "/admin|/internal|/debug|/test|/staging|/dev|/management|/console" "$IN" > "$CAND/admin-paths.txt"
grep -E "/oauth|/login|/auth|/sso|/saml|/oidc|/callback|/token" "$IN" > "$CAND/auth-paths.txt"
# User-controlled CSS injection surface — no gf pattern exists for this, grep manually
grep -iE "theme|profile|signature|customize|email|invoice|pdf|render|markdown" "$IN" > "$CAND/css-injection.txt"

# --- gf pattern classification (skip block if gf isn't installed) ---
if command -v gf >/dev/null; then
  for pattern in xss ssrf idor sqli redirect lfi rce; do
    cat "$IN" | gf "$pattern" > "$CAND/$pattern.txt"
  done
fi

for f in "$CAND"/*.txt; do
  n=$(wc -l < "$f")
  [ "$n" -gt 0 ] && echo "[+] $(basename "$f"): $n"
done
```

## Output

`recon/$TARGET/candidates/*.txt` — one file per bug class, each a filtered subset of `urls.txt`. Any non-empty `css-injection.txt` is a direct cue to run the web2-vuln-classes CSS Injection tests, if that skill is available.

## Notes

- These are **candidates, not confirmed vectors** — a URL matching the `sqli` pattern means it has a parameter shape worth testing, not that it's injectable.
- Prioritize by impact, not by candidate-list size: a short `admin-paths.txt` with one real hit usually matters more than a long `xss.txt` of low-value reflected params.
- If `gf` isn't installed, the manual-grep buckets alone (params, API, uploads, admin, auth) are usually enough to start manual testing — gf mainly adds speed and broader pattern coverage, not a different category of signal.
