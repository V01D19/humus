---
name: recon-github-dorking
description: Search the target organization's public GitHub repos for leaked secrets (API keys, passwords, private keys, .env files) using gh CLI search and GitDorker. Use when asked to GitHub-dork a target, check for leaked credentials on GitHub, or search a company's repos for secrets before hunting the live app.
---

# GitHub Dorking

Checks whether the target org has leaked credentials in public repos — often faster and higher-signal than live-app testing, and worth doing before diving into the app itself.

## Prerequisites

```bash
which gh || echo "[!] install GitHub CLI: https://cli.github.com"
gh auth status || gh auth login
```

## Run

```bash
TARGET_ORG="TargetOrgName"   # the org's actual GitHub handle, not a guess
RECON_DIR="recon/$TARGET_ORG"
mkdir -p "$RECON_DIR"
OUT="$RECON_DIR/github-dorks.txt"
: > "$OUT"

for query in "password" "api_key" "Authorization: Bearer" ".env" "BEGIN RSA PRIVATE KEY" "client_secret"; do
  echo "=== $query ===" >> "$OUT"
  gh search code "$query" --owner "$TARGET_ORG" --json path,repository 2>/dev/null \
    | jq -c '.[]' >> "$OUT"
done

echo "[+] Hits logged: $(grep -c '"path"' "$OUT")"
```

GitDorker, if cloned locally, covers a much larger dork list in one pass:

```bash
python3 ~/tools/GitDorker/GitDorker.py -t "$GITHUB_TOKEN" -d ~/tools/GitDorker/Dorks/alldorksv3 \
  -q "$TARGET_ORG" -org
```

## Output

`recon/$TARGET_ORG/github-dorks.txt` — one block per query, with file path and repo reference per hit.

## Notes

- Every hit needs a human look — most "password" matches are variable names, test fixtures, or documentation, not live credentials.
- Confirm the repo actually belongs to the target org (not a fork, a tutorial repo, or an unrelated project that happens to share a name) before treating a hit as in-scope.
- A live, working credential found this way is a strong finding on its own; report it through the program's secret-disclosure process rather than using it to access anything further.
