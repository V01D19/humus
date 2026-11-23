---
name: recon-monitoring
description: Set up scheduled monitoring for a target — new-subdomain alerts and GitHub commit watches that flag auth/permission-related code changes — so new attack surface is caught before other hunters find it. Use when asked to set up continuous monitoring, watch for new subdomains, or alert on relevant code changes for an ongoing target.
---

# Continuous Monitoring

One-time setup per target. Runs on a schedule and surfaces new attack surface (new subdomains, risky code changes) between full recon passes.

## New Subdomain Alerts

```bash
#!/bin/bash
# save as ~/monitors/subs-watch-$TARGET.sh
TARGET="target.com"
KNOWN="recon/$TARGET/subs-known.txt"
FRESH="$(mktemp)"

subfinder -d "$TARGET" -silent > "$FRESH"
if [ -n "$CHAOS_API_KEY" ]; then
  curl -s "https://dns.projectdiscovery.io/dns/$TARGET/subdomains" \
    -H "Authorization: $CHAOS_API_KEY" \
    | jq -r '.[]' | sed "s/\$/.${TARGET}/" >> "$FRESH"
fi

NEW=$(comm -23 <(sort -u "$FRESH") <(sort -u "$KNOWN" 2>/dev/null))
if [ -n "$NEW" ]; then
  echo "NEW SUBDOMAINS on $TARGET:"
  echo "$NEW"
  echo "$NEW" >> "$KNOWN"
fi
rm -f "$FRESH"
```

Schedule with cron (daily is usually enough): `0 8 * * * /bin/bash ~/monitors/subs-watch-$TARGET.sh`

## GitHub Commit Watch

```bash
#!/bin/bash
# save as ~/monitors/github-watch-$REPO.sh (replace / with _ in filename)
REPO="TargetOrg/target-app"
LAST_SHA="recon/${REPO//\//_}-last-sha.txt"

CURRENT=$(curl -s "https://api.github.com/repos/$REPO/commits?per_page=1" | jq -r '.[0].sha')
KNOWN=$(cat "$LAST_SHA" 2>/dev/null)

if [ "$CURRENT" != "$KNOWN" ] && [ -n "$CURRENT" ]; then
  echo "New commit on $REPO: $CURRENT"
  echo "$CURRENT" > "$LAST_SHA"
  curl -s "https://api.github.com/repos/$REPO/commits/$CURRENT" \
    | jq -r '.files[].filename' | grep -E "auth|middleware|route|permission|role|admin"
fi
```

Schedule more frequently since commits are cheap to check: `*/30 * * * * /bin/bash ~/monitors/github-watch-$REPO.sh`

## Output

Alerts print to stdout when something new is found (wire to whatever notification channel is available — email, Slack webhook, etc.). `subs-known.txt` and `*-last-sha.txt` persist state between runs so only genuinely new items alert.

## Notes

- Only set this up for targets that scored well on **recon-target-scoring** and that you intend to keep hunting over time — monitoring every program you've ever looked at is noise.
- A new subdomain alert is a cue to re-run **recon-live-hosts** → **recon-url-discovery** on just that host, not the whole target again.
- A commit touching `auth`/`permission`/`role` files is a cue to re-test the affected flow soon — access-control regressions are commonly introduced and commonly missed by other hunters in the window right after deploy.
