---
name: login-process
description: Automates test-account registration, temp-mail OTP/link verification, and session persistence via Playwright for authenticated testing.
mode: active
---

# Login Process

## Objective

Create a disposable, authorized test account on one target, verify it through a
temporary mailbox, and persist the resulting session on disk so later skills can
run authenticated checks. One label equals one account; use `user1` and `user2`
for IDOR/BAC comparisons.

This is a micro-skill. Run it before a skill that needs a session, then stop.
Do not chain into target analysis phases.

## Authorization and safety

- Run only against targets with explicit written authorization that covers test
  account creation.
- Never use real, personal, shared, or production credentials.
- Never solve, bypass, outsource, or purchase a CAPTCHA solution. Pause and let
  the operator solve it in the visible browser. Re-run without `--headless` if a
  challenge appears.
- Do not brute-force, enumerate accounts, or retry passwords. One registration
  attempt per label.
- Stay on the target host. The script rejects out-of-scope workspaces, login
  URLs, and verification links.
- A session obtained here is valid only for the authorized target. Never replay
  it against another host or unrelated service.
- If authorization or scope is unclear, stop and ask.

## Inputs

- `<target>`: authorized lowercase hostname, for example `app.example.com`.
- `workspace/<target>/` prepared by an earlier phase, or created here.
- Python 3 with Playwright and a locally installed Chromium.
- Network access to the target and one temporary-mail provider.
- Optional: a login/start URL, or an explicit signup URL, if discovery is unclear.

Check tooling before use; do not install silently:

```bash
/usr/bin/python3 -c 'from playwright.sync_api import sync_playwright; print("playwright ok")'
/usr/bin/python3 -m playwright install --dry-run chromium
```

Chromium launch check (output to the phase log):

```bash
/usr/bin/python3 - <<'PY' >> "workspace/app.example.com/logs/03-login-process.log" 2>&1
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    browser.close()
print("chromium launch ok")
PY
```

If Playwright or Chromium is missing, log the exact failure and stop. Install
only with operator approval, then re-run this skill.

## Read first

1. `AGENTS.md`
2. `workspace/<target>/checklist.md` if it exists

## Output contract

| Path | Contents |
| --- | --- |
| `workspace/<target>/auth/<account-label>_storage.json` | Playwright storage state, filtered to target cookies and origins |
| `workspace/<target>/auth/<account-label>.env` | `COOKIE_HEADER`, optional `AUTH_BEARER`, and storage tokens |
| `workspace/<target>/auth/accounts.tsv` | Append/update index: label, email, UTC time, paths, counts |
| `workspace/<target>/logs/03-login-process.log` | Redacted operational log |
| `workspace/<target>/checklist.md` | Appended `auth.1`–`auth.4` items |

The `.env` file uses shell-safe quoting and mode `0600`. Expected keys:

```text
AUTH_TARGET AUTH_ACCOUNT_LABEL AUTH_EMAIL AUTH_CREATED_UTC
AUTH_LOGIN_URL AUTH_STORAGE_STATE COOKIE_HEADER
AUTH_BEARER                      # only when a Bearer header was observed
LOCALSTORAGE_* SESSIONSTORAGE_*  # only auth-like keys
```

`accounts.tsv` columns:
`label  email  created_utc  login_url  storage_state  env_file  cookie_count  bearer  storage_keys`

A rerun with the same label replaces that label's `.env`, storage state, and TSV
row. Use a new label to preserve a previous session.

## Rules

- Disk only. Never print passwords, OTPs, cookies, bearer tokens, storage values,
  or `.env` contents to the terminal or chat.
- Redact logs at write time. Report counts, booleans, and paths only. Email
  local-parts are masked in logs; `accounts.tsv` keeps the account address for
  operator use.
- Enforce `0600` on auth files. The repo already ignores `workspace/`; the script
  aborts if the auth paths are not git-ignored.
- Never commit, sync, upload, or screenshot session material. Never place it in
  `skills/`, reports, or chat.
- Never load auth files into the LLM context and never `cat` them.
- Do not validate, replay, or test discovered credentials elsewhere.
- Public temp-mail inboxes are not private. Use them only for disposable test
  accounts and never send personal or sensitive data to them.
- Keep the phase log non-empty; a run without a log entry is a failure.
- Do not mark an item `[x]` if its artifact is missing, zero bytes, or unverifiable.

## Checklist

### auth.1 Verify tooling and initialize auth storage

- [ ] `auth.1` Verify Playwright, prepare `auth/`, confirm git-ignore
  - Validate `<target>` and require the workspace to be exactly `workspace/<target>`.
  - Create `workspace/<target>/auth/` and `workspace/<target>/logs/` if absent.
  - Append the `auth.1`–`auth.4` items to `checklist.md` only if `auth.1` is absent.
  - Confirm Playwright imports and Chromium starts.
  - Confirm the planned auth paths are git-ignored.
  - artifact: `workspace/<target>/auth/`
  - artifact: `workspace/<target>/checklist.md`
  - log: `workspace/<target>/logs/03-login-process.log`

Example:

```bash
TARGET="app.example.com"   # replace with the authorized target
BASE="workspace/$TARGET"
/usr/bin/mkdir -p "$BASE/auth" "$BASE/logs"
[ -f "$BASE/checklist.md" ] || : > "$BASE/checklist.md"
printf '[%s] phase=auth skill=login-process target=%s step=auth.1\n' \
  "$(/usr/bin/date -u +%FT%TZ)" "$TARGET" \
  >> "$BASE/logs/03-login-process.log"

if ! /usr/bin/grep -q '`auth.1`' "$BASE/checklist.md"; then
  /usr/bin/printf '%s\n' \
    '' '## Auth — Disposable test sessions' \
    '- [ ] `auth.1` Verify Playwright, prepare `auth/`, confirm git-ignore' \
    '  - artifact: `workspace/<target>/auth/`' \
    '  - artifact: `workspace/<target>/checklist.md`' \
    '  - log: `workspace/<target>/logs/03-login-process.log`' \
    '- [ ] `auth.2` Register and verify a test account' \
    '  - artifact: `workspace/<target>/auth/<account-label>_storage.json`' \
    '  - artifact: `workspace/<target>/auth/<account-label>.env`' \
    '  - log: `workspace/<target>/logs/03-login-process.log`' \
    '- [ ] `auth.3` Verify the session with one read-only check' \
    '  - artifact: `workspace/<target>/auth/accounts.tsv`' \
    '  - log: `workspace/<target>/logs/03-login-process.log`' \
    '- [ ] `auth.4` Verify outputs, close the phase' \
    '  - artifact: `workspace/<target>/checklist.md`' \
    '  - log: `workspace/<target>/logs/03-login-process.log`' \
    >> "$BASE/checklist.md"
fi
```

Git-ignore confirmation (the script repeats this and fails closed):

```bash
{
  /usr/bin/git -C . check-ignore -q "$BASE/auth/user1.env" &&
  /usr/bin/git -C . check-ignore -q "$BASE/auth/user1_storage.json"
} >> "$BASE/logs/03-login-process.log" 2>&1
```

If either path is not ignored, add `workspace/` or explicit patterns
(`workspace/**/auth/*.env`, `workspace/**/auth/*_storage.json`,
`workspace/**/auth/accounts.tsv`) to `.gitignore`, then re-run.

### auth.2 Register and verify a test account

- [ ] `auth.2` Register and verify a test account
  - Run the script for the requested label. Default label is `user1`; use
    `user2` for a second account.
  - The script acquires a disposable mailbox, discovers the signup page, fills
    the form with a locally generated password, handles a human-verification
    challenge, and polls for an OTP or verification link.
  - If verification requires a manual step, complete it in the visible browser.
  - Redirect command output to the phase log. Never echo the password.
  - artifact: `workspace/<target>/auth/<account-label>_storage.json`
  - artifact: `workspace/<target>/auth/<account-label>.env`
  - log: `workspace/<target>/logs/03-login-process.log`

```bash
TARGET="app.example.com"
BASE="workspace/$TARGET"
/usr/bin/python3 skills/03-login-process/scripts/auto_login.py \
  --target "$TARGET" \
  --workspace "$BASE" \
  --account-label user1 \
  >> "$BASE/logs/03-login-process.log" 2>&1
```

Useful options:

| Option | Purpose |
| --- | --- |
| `--account-label <label>` | `user1` (default), `user2`, and so on |
| `--headless` | No visible browser; human-verification then fails closed |
| `--login-url <url>` | Start discovery from a login page in scope |
| `--signup-url <url>` | Use an explicit registration page in scope |
| `--email <address>` | Skip temp-mail; verify manually in the browser |
| `--provider <name>` | Force `guerrillamail`, `1secmail`, or `mailinator` |
| `--verify-timeout <s>` | Mailbox/manual wait, default `300` |
| `--captcha-timeout <s>` | Operator solve time, default `300` |
| `--poll-interval <s>` | Mailbox poll interval, default `10` |
| `--auth-timeout <s>` | Post-verification session wait, default `45` |

Temp-mail providers are tried in order: `guerrillamail`, `1secmail`, then
`mailinator` as fallback. The `mail.tm` web UI is not automated because it
requires creating a separate mail.tm account; pass `--provider` or use `--email`
if the defaults are blocked.

Exit codes: `0` success, `2` Playwright/Chromium, `3` signup not found,
`4` challenge timeout, `5` no session, `6` no mailbox, `7` not git-ignored,
`130` interrupted. On any non-zero exit, leave `auth.2`–`auth.4` unchecked and
record the reason in the log and checklist.

### auth.3 Verify the session with one read-only check

- [ ] `auth.3` Verify the session with one read-only check
  - The script performs one `GET` of the target root and reports only an
    authenticated-hint boolean, plus cookie and storage-token counts.
  - Confirm the auth files exist and are non-zero without printing values.
  - Confirm `accounts.tsv` has one row for the label.
  - Never print cookie values, bearer tokens, OTPs, or `.env` lines.
  - artifact: `workspace/<target>/auth/accounts.tsv`
  - log: `workspace/<target>/logs/03-login-process.log`

Count-only checks:

```bash
BASE="workspace/app.example.com"
LABEL="user1"
/usr/bin/wc -c "$BASE/auth/${LABEL}.env" "$BASE/auth/${LABEL}_storage.json" \
  >> "$BASE/logs/03-login-process.log" 2>&1
/usr/bin/grep -c '^COOKIE_HEADER=' "$BASE/auth/${LABEL}.env" \
  >> "$BASE/logs/03-login-process.log" 2>&1
/usr/bin/grep -cE '^(AUTH_BEARER|LOCALSTORAGE_|SESSIONSTORAGE_)' "$BASE/auth/${LABEL}.env" \
  >> "$BASE/logs/03-login-process.log" 2>&1
/usr/bin/awk -F'\t' -v label="$LABEL" '$1 == label {count += 1} END {print count + 0}' \
  "$BASE/auth/accounts.tsv" >> "$BASE/logs/03-login-process.log" 2>&1
```

The final script line reports `read_only_check=yes|no`. If it is `no` and the
auth files also contain no non-empty cookies or auth tokens, leave `auth.3` and
`auth.4` unchecked. If a cookie or token is present but the hint is `no`, record
that limitation in the checklist/log and continue. Do not weaken the check or
retry credentials.

### auth.4 Verify outputs and stop

- [ ] `auth.4` Verify outputs, close the phase
  - Confirm every `auth.1`–`auth.3` artifact exists and is non-zero.
  - Mark `auth.1`–`auth.4` as `[x]` only after those checks pass.
  - Report only: account label, auth file paths, and verification status.
  - Reply with counts and paths, never raw tokens, cookies, OTPs, or passwords.
  - Stop. Do not start another phase.
  - artifact: `workspace/<target>/checklist.md`
  - log: `workspace/<target>/logs/03-login-process.log`

## Downstream use

Playwright:

```python
context = browser.new_context(
    storage_state="workspace/app.example.com/auth/user1_storage.json"
)
```

Shell or HTTP client, in the same isolated shell:

```bash
set -a
. "workspace/app.example.com/auth/user1.env"
set +a
# Use $COOKIE_HEADER and, only if set, "Authorization: Bearer $AUTH_BEARER"
# against https://app.example.com only.
```

Sessions expire. Re-run this skill with the same label to refresh, or use a new
label to keep the old session. Do not inspect session files in chat, and never
copy them outside `workspace/<target>/auth/`.

## Failure handling

- Missing Playwright/Chromium: log it, leave `auth.1` unchecked, stop. Install
  only with approval.
- No signup page: log the discovery attempts and exit `3`. Ask the operator for
  `--signup-url` instead of guessing more paths.
- CAPTCHA: one short notice, then wait up to `--captcha-timeout`. Headless mode
  fails closed; re-run visibly.
- No mailbox provider: log each provider failure and exit `6`. Use `--email`
  with an operator-monitored disposable address only if authorized.
- No verification email or link: log it; if still unauthenticated, exit `5` and
  leave the remaining items unchecked.
- Supported flow: single-page email + password registration with optional
  OTP/link verification. Multi-step wizards, passwordless-only, phone, or
  OAuth-only signup need manual handling and are out of scope.
- Never bypass a control, fabricate success, or write placeholder auth files.
