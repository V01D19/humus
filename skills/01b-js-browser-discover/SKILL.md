---
name: js-browser-discover
description: Captures runtime and lazy-loaded JavaScript assets using a local browser.
---

# Browser JS Discovery

## Objective

Complement phase 01 by loading the authorized target in a local Chromium instance
and capturing runtime and lazy-loaded JavaScript that static crawling misses.
The browser is used only against the live target. Files under `raw_js/` are never
opened or executed by this script.

## Inputs

- `<target>`: an authorized domain. Subdomains of the target are in scope.
- Confirmed written authorization and an agreed scope.
- `workspace/<target>/` prepared by phase 01, or created here.
- Python 3 with Playwright and a locally installed Chromium.
- Explicit tool paths, for example `/usr/bin/python3`, `/usr/bin/grep`,
  `/usr/bin/awk`, `/usr/bin/find`, `/usr/bin/wc`, and `/usr/bin/curl`.
  Verify each path exists before use; do not install tools silently.

## Read first

1. `AGENTS.md`
2. `workspace/<target>/checklist.md` if it exists

## Output contract

| Path | Contents |
| --- | --- |
| `workspace/<target>/raw_js/*.js` | Newly captured JavaScript, named `<host>_<slug>_<sha12>.js` |
| `workspace/<target>/raw_js/manifest.tsv` | Existing rows plus new rows with `source=browser_lazy` |
| `workspace/<target>/raw_js/sourcemaps/*.map` | Public source maps found from new JavaScript |
| `workspace/<target>/raw_js/sourcemaps.tsv` | Source map probe results |
| `workspace/<target>/logs/01b-js-browser-discover.log` | Phase log |
| `workspace/<target>/checklist.md` | Appended phase 01b items |

## Rules

- Stay in scope. The script blocks out-of-scope hosts and all methods other than
  `GET`, `HEAD`, and `OPTIONS`.
- Stay read-only. Never submit forms, log out, delete, purchase, confirm, or change
  account state. The script skips destructive controls and form buttons.
- Never authenticate, reuse cookies, load a browser profile, or bypass access controls.
- Never open downloaded JavaScript files in the browser or execute them outside
  the live target page.
- Deduplicate by SHA-256 against `raw_js/manifest.tsv`; never overwrite an existing file.
- Redact query strings, tokens, cookies, and authorization values from logs and chat.
- Keep command output in the phase log. Chat replies contain only counts and paths.
- Do not mark phase 01b complete if the log is empty or `manifest.tsv` was not updated.

## Checklist

### 01b.1 Verify Playwright and initialize phase 01b

- [ ] `01b.1` Verify Playwright and initialize phase 01b
  - Validate `<target>` as a lowercase hostname and keep all data under `workspace/<target>/`.
  - Create `raw_js`, `raw_js/sourcemaps`, and `logs` if absent.
  - Create `checklist.md` if absent, then append the `01b.1`–`01b.4` items without
    overwriting phase 01. Skip appending if `01b.1` is already present.
  - Write a start header to the phase log.
  - Verify the Playwright Python package imports and Chromium launches.
  - artifact: `workspace/<target>/raw_js/`
  - artifact: `workspace/<target>/checklist.md`
  - log: `workspace/<target>/logs/01b-js-browser-discover.log`

Example:

```bash
TARGET="app.example.com"   # replace with the authorized target
BASE="workspace/$TARGET"
/usr/bin/mkdir -p "$BASE"/{raw_js,raw_js/sourcemaps,logs}
[ -f "$BASE/checklist.md" ] || : > "$BASE/checklist.md"
printf '[%s] phase=01b skill=js-browser-discover target=%s step=init\n' \
  "$(/usr/bin/date -u +%FT%TZ)" "$TARGET" \
  >> "$BASE/logs/01b-js-browser-discover.log"

/usr/bin/python3 - <<'PY' >> "$BASE/logs/01b-js-browser-discover.log" 2>&1
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    browser = p.chromium.launch(headless=True)
    browser.close()
print("playwright chromium launch OK")
PY
```

Append the phase items only once:

```bash
if ! /usr/bin/grep -q '`01b.1`' "$BASE/checklist.md"; then
  /usr/bin/printf '%s\n' \
    '' '## Phase 01b — Browser JS discovery' \
    '- [ ] `01b.1` Verify Playwright and initialize phase 01b' \
    '  - artifact: `workspace/<target>/raw_js/`' \
    '  - log: `workspace/<target>/logs/01b-js-browser-discover.log`' \
    '- [ ] `01b.2` Capture runtime and lazy-loaded JavaScript' \
    '  - artifact: `workspace/<target>/raw_js/manifest.tsv`' \
    '  - log: `workspace/<target>/logs/01b-js-browser-discover.log`' \
    '- [ ] `01b.3` Probe new JavaScript for source maps' \
    '  - artifact: `workspace/<target>/raw_js/sourcemaps.tsv`' \
    '  - log: `workspace/<target>/logs/01b-js-browser-discover.log`' \
    '- [ ] `01b.4` Verify outputs and stop' \
    '  - artifact: `workspace/<target>/checklist.md`' \
    '  - log: `workspace/<target>/logs/01b-js-browser-discover.log`' \
    >> "$BASE/checklist.md"
fi
```

### 01b.2 Capture runtime and lazy-loaded JavaScript

- [ ] `01b.2` Capture runtime and lazy-loaded JavaScript
  - Run the capture script with the authorized target and workspace.
  - The script loads `manifest.tsv` hashes, visits `https://<target>`, scrolls to
    trigger lazy chunks, clicks only safe same-origin tabs and menus, and saves new
    unique bodies under `raw_js/`.
  - New manifest rows use `source=browser_lazy`.
  - Redirect stdout and stderr to the phase log.
  - artifact: `workspace/<target>/raw_js/*.js`
  - artifact: `workspace/<target>/raw_js/manifest.tsv`
  - log: `workspace/<target>/logs/01b-js-browser-discover.log`

Example:

```bash
/usr/bin/python3 skills/01b-js-browser-discover/scripts/capture_lazy_js.py \
  --target "$TARGET" --workspace "$BASE" --headless --max-pages 15 \
  >> "$BASE/logs/01b-js-browser-discover.log" 2>&1
```

For visual monitoring, replace `--headless` with `--headless false` or `--no-headless`.
The script exits non-zero when the browser cannot start or no page can be visited;
inspect the log for the impact, never paste it into chat.

### 01b.3 Probe new JavaScript for source maps

- [ ] `01b.3` Probe new JavaScript for source maps
  - Select manifest rows with `source=browser_lazy`.
  - Search each local JavaScript file for `sourceMappingURL=` and resolve the value
    against the row's `final_url`. Skip `data:` references.
  - Also probe the conventional `<js-url>.map` candidate.
  - Probe only public maps, with a browser User-Agent, a timeout, and no credentials.
  - Save successful map bodies under `raw_js/sourcemaps/` as
    `<host>_<slug>_<sha12>.map`, deduplicated by SHA-256.
  - Append `js_url`, `map_url`, `http_status`, `bytes`, `sha256`, and `local_path`
    to `raw_js/sourcemaps.tsv`. Record misses with zero bytes.
  - Zero hits is valid. Keep the probe result in `sourcemaps.tsv` and the log; do not
    invent map files.
  - artifact: `workspace/<target>/raw_js/sourcemaps.tsv`
  - artifact: `workspace/<target>/raw_js/sourcemaps/` when at least one map is found
  - log: `workspace/<target>/logs/01b-js-browser-discover.log`

Example probe:

```bash
/usr/bin/python3 - "$BASE" >> "$BASE/logs/01b-js-browser-discover.log" 2>&1 <<'PY'
import hashlib, os, re, sys, urllib.error, urllib.parse, urllib.request

base = sys.argv[1]
target = os.path.basename(base.rstrip("/"))
raw = os.path.join(base, "raw_js")
outdir = os.path.join(raw, "sourcemaps")
tsv = os.path.join(raw, "sourcemaps.tsv")
manifest = os.path.join(raw, "manifest.tsv")
ua = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")
limit = 30 * 1024 * 1024
os.makedirs(outdir, exist_ok=True)

def in_scope(url):
    host = (urllib.parse.urlsplit(url).hostname or "").lower().rstrip(".")
    return host == target or host.endswith("." + target)

class SameScopeRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not in_scope(newurl):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)

opener = urllib.request.build_opener(SameScopeRedirect)

rows = []
with open(manifest, encoding="utf-8", errors="replace") as fh:
    first = fh.readline().rstrip("\n").split("\t")
    if "sha256" in [field.strip().lower() for field in first]:
        header = [field.strip().lower() for field in first]
    else:
        header = ["sha256", "bytes", "http_status", "content_type",
                  "source", "final_url", "local_path"]
        fh.seek(0)
    idx = {name: i for i, name in enumerate(header)}
    for line in fh:
        fields = line.rstrip("\n").split("\t")
        if len(fields) <= max(idx.get("source", 4), idx.get("final_url", 5),
                              idx.get("local_path", 6)):
            continue
        if fields[idx.get("source", 4)] == "browser_lazy":
            rows.append((fields[idx.get("final_url", 5)],
                         fields[idx.get("local_path", 6)]))

def safe(url):
    p = urllib.parse.urlsplit(url)
    return f"{p.scheme}://{p.netloc}{p.path}" + ("?<redacted>" if p.query else "")

if not os.path.exists(tsv) or os.path.getsize(tsv) == 0:
    with open(tsv, "w", encoding="utf-8") as fh:
        fh.write("js_url\tmap_url\thttp_status\tbytes\tsha256\tlocal_path\n")

def probe(js_url, map_url):
    if not in_scope(map_url):
        return False
    status, body, ctype = 0, b"", ""
    try:
        req = urllib.request.Request(map_url, headers={
            "User-Agent": ua, "Accept": "application/json,*/*;q=0.8"})
        with opener.open(req, timeout=20) as resp:
            status = resp.status
            body = resp.read(limit + 1)
            ctype = (resp.headers.get("Content-Type") or "").lower()
    except urllib.error.HTTPError as exc:
        status = exc.code
    except Exception:
        status = 0
    head = body[:64].lstrip().lower()
    jsonish = head[:1] in (b"{", b"[")
    hit = (status == 200 and 0 < len(body) <= limit and "text/html" not in ctype
           and (jsonish or "json" in ctype)
           and not head.startswith((b"<!doctype", b"<html")))
    local = ""
    if hit:
        sha = hashlib.sha256(body).hexdigest()
        p = urllib.parse.urlsplit(map_url)
        host = (p.hostname or "map")[:80]
        slug = re.sub(r"[^A-Za-z0-9._-]+", "_", p.path).strip("._-")[:80] or "map"
        name = f"{host}_{slug}_{sha[:12]}.map"
        path = os.path.join(outdir, name)
        if not os.path.exists(path):
            with open(path, "wb") as fh:
                fh.write(body)
        local = "raw_js/sourcemaps/" + name
        row = [safe(js_url), safe(map_url), str(status), str(len(body)), sha, local]
    else:
        row = [safe(js_url), safe(map_url), str(status), "0", "", ""]
    with open(tsv, "a", encoding="utf-8") as fh:
        fh.write("\t".join(row) + "\n")
    return hit

seen, hits, missing = set(), 0, 0
for js_url, local_path in rows:
    local = local_path if os.path.isabs(local_path) else os.path.join(base, local_path)
    try:
        with open(local, "rb") as fh:
            text = fh.read(limit + 1).decode("utf-8", "replace")
    except OSError:
        missing += 1
        continue
    candidates = []
    for match in re.finditer(r"sourceMappingURL\s*=\s*([^\s*]+)", text):
        ref = match.group(1).strip("'\"")
        if not ref.startswith("data:"):
            candidates.append(urllib.parse.urljoin(js_url, ref))
    p = urllib.parse.urlsplit(js_url)
    candidates.append(p._replace(query="", fragment="").geturl() + ".map")
    for map_url in candidates:
        if not in_scope(map_url) or map_url in seen:
            continue
        seen.add(map_url)
        hits += 1 if probe(js_url, map_url) else 0

print(f"sourcemap_new_js={len(rows)} missing_local={missing} probes={len(seen)} "
      f"hits={hits} tsv=raw_js/sourcemaps.tsv")
PY
```

### 01b.4 Verify outputs and stop

- [ ] `01b.4` Verify outputs and stop
  - Confirm the phase log is non-zero.
  - Confirm the current run's `step=done` line reports `saved=` greater than zero,
    and that `raw_js/manifest.tsv` data-row count increased after 01b.2. Compare the
    log's `manifest_loaded rows=` and `step=done manifest_rows=` values. If no new
    JavaScript was captured, leave `01b.2` and `01b.4` unchecked, record the
    zero-capture reason, and report the blocker.
  - Confirm `raw_js/sourcemaps.tsv` exists and is non-zero. A header-only file with
    a zero-hit summary is valid when no maps were found.
  - Mark `01b.1`–`01b.4` as `[x]` only when their artifacts and log entries exist.
  - Reply with counts and paths only: new JS files, browser_lazy manifest rows,
    source maps found, log path, and manifest path.
  - Stop. Do not begin phase 02 or the reviewer.

Verification example:

```bash
LOG="$BASE/logs/01b-js-browser-discover.log"
/usr/bin/find "$BASE/raw_js" -maxdepth 1 -type f -name '*.js' -size +0c | /usr/bin/wc -l
/usr/bin/awk -F'\t' '$5=="browser_lazy"' "$BASE/raw_js/manifest.tsv" | /usr/bin/wc -l
/usr/bin/grep 'step=done' "$LOG" | /usr/bin/tail -n 1 | /usr/bin/grep -o 'saved=[0-9]*'
/usr/bin/grep -E 'step=(manifest_loaded|done)' "$LOG" | /usr/bin/tail -n 2
/usr/bin/find "$BASE/raw_js/sourcemaps" -type f -name '*.map' -size +0c | /usr/bin/wc -l
/usr/bin/wc -c "$LOG"
```

## Failure handling

- If Playwright or Chromium is missing, log the exact failure, leave `01b.1` and
  downstream items `[ ]`, and report the blocker. Do not install packages silently.
- If the target is unreachable or blocks the browser, log it, leave affected items
  `[ ]`, and report the blocker.
- The browser aborts out-of-scope hosts and non-`GET`/`HEAD`/`OPTIONS` requests.
  Pages that depend on them may render partially; record the limitation and continue.
- If zero new JavaScript is captured, keep the log and manifest unchanged or
  header-only, note that static phase 01 results remain authoritative, and stop.
- Never fabricate files, hashes, source maps, URLs, or counts.
