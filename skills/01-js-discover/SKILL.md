---
name: js-discover
description: Collects and organizes JavaScript assets for a target domain.
---

# JS Discovery

## Objective

Build a deduplicated, locally stored corpus of in-scope JavaScript for one target,
including inline code and exposed source maps, so the next phase can analyze it
without network access.

## Inputs

- `<target>`: an authorized hostname or domain, for example `app.example.com`.
- Confirmed scope and authorization.
- Local tools referenced by explicit full paths, for example:
  - `/path/to/katana` for live crawling
  - `/path/to/waymore` or `/path/to/gau` for archived URLs
  - `/usr/bin/curl` for downloads and map probes
  - `/usr/bin/grep`, `/usr/bin/sort`, `/usr/bin/wc`, `/usr/bin/find`,
    `/usr/bin/du`, `/usr/bin/cut`, `/usr/bin/jq`, and `/usr/bin/sha256sum`
  - an HTML parser such as `/path/to/htmlq` or `/path/to/pup`
- Before running any step, verify each exact path exists and is executable
  (for example with `test -x <path>`). Do not guess paths, rely on `PATH`
  lookups, or install tools. If a required path is absent, stop and report it,
  or use another already-installed tool at an explicit path.

## Read first

1. `AGENTS.md`
2. `workspace/<target>/checklist.md` if it already exists

## Output contract

| Path | Contents |
| --- | --- |
| `workspace/<target>/raw_js/*.js` | Unique downloaded and inline JavaScript |
| `workspace/<target>/raw_js/sourcemaps/*.map` | Publicly exposed source maps |
| `workspace/<target>/raw_js/live_js_urls.txt` | Live JavaScript URLs |
| `workspace/<target>/raw_js/archived_js_urls.txt` | Archived JavaScript URLs |
| `workspace/<target>/raw_js/all_js_urls.txt` | Deduplicated remote URL list |
| `workspace/<target>/raw_js/inline_sources.tsv` | Inline block to page mapping |
| `workspace/<target>/raw_js/sourcemaps.tsv` | Source map probe results |
| `workspace/<target>/raw_js/manifest.tsv` | Download manifest |
| `workspace/<target>/logs/01-js-discover.log` | Phase log |
| `workspace/<target>/checklist.md` | Phase checklist and state |

## Rules

- Keep every request in scope and read-only.
- Do not bypass authentication or access controls to obtain a file.
- Do not execute JavaScript.
- Deduplicate URLs before fetching and deduplicate bodies by SHA-256.
- Never print crawler or downloader output; redirect it to the phase log.
- Use safe filenames. Never place a URL directly into a path.

## Checklist

### 01.1 Initialize workspace and checklist

- [ ] `01.1` Initialize workspace and checklist
  - Validate `<target>` and confirm it stays under `workspace/`.
  - Create `raw_js`, `raw_js/sourcemaps`, `analyzed`, `logs`, and `reports`.
  - Create `checklist.md` if absent with a phase 01 header and items `01.1`–`01.7`.
    Do not overwrite an existing checklist.
  - Write a start header to the phase log.
  - artifact: `workspace/<target>/raw_js/`
  - artifact: `workspace/<target>/checklist.md`
  - log: `workspace/<target>/logs/01-js-discover.log`

Example:

```bash
TARGET="app.example.com"   # replace with the authorized target
BASE="workspace/$TARGET"
/usr/bin/mkdir -p "$BASE"/{raw_js,raw_js/sourcemaps,analyzed,logs,reports}
/usr/bin/touch "$BASE/logs/01-js-discover.log"
printf '[%s] phase=01 step=init target=%s\n' "$(/usr/bin/date -u +%FT%TZ)" "$TARGET" \
  >> "$BASE/logs/01-js-discover.log"
```

### 01.2 Gather live JavaScript URLs

- [ ] `01.2` Gather live JavaScript URLs
  - Crawl the seed and in-scope pages (for example with `/path/to/katana -jc`,
    or an equivalent crawler plus an HTML parser at an explicit path).
  - Collect `<script src="...">` values, module imports, and dynamic chunks.
  - Resolve relative URLs, remove fragments, keep in-scope hosts, sort, and deduplicate.
  - Save one URL per line to `raw_js/live_js_urls.txt`.
  - Log the exact tool path used, request count, and resulting URL count.
  - artifact: `workspace/<target>/raw_js/live_js_urls.txt`
  - log: `workspace/<target>/logs/01-js-discover.log`

Example:

```bash
/path/to/katana -u "https://$TARGET" -jc -d 3 -silent \
  | /usr/bin/grep -Ei '\.js([?#]|$)' | /usr/bin/sort -u \
  > "$BASE/raw_js/live_js_urls.txt" 2>> "$BASE/logs/01-js-discover.log"
/usr/bin/wc -l "$BASE/raw_js/live_js_urls.txt" >> "$BASE/logs/01-js-discover.log" 2>&1
```

### 01.3 Extract inline JavaScript

- [ ] `01.3` Extract inline JavaScript
  - Fetch in-scope HTML pages found during crawling.
  - Extract each non-empty `<script>` block that has no `src`.
  - Skip non-executable blocks such as `application/ld+json`; note skipped types in the log.
  - Save each block as `raw_js/inline_<sha8>.js`.
  - Record `sha8`, page URL, byte count, and script type in `raw_js/inline_sources.tsv`.
  - Log the number of pages parsed and blocks saved.
  - artifact: `workspace/<target>/raw_js/inline_*.js`
  - artifact: `workspace/<target>/raw_js/inline_sources.tsv`
  - log: `workspace/<target>/logs/01-js-discover.log`

### 01.4 Gather archived JavaScript URLs

- [ ] `01.4` Gather archived JavaScript URLs
  - Query local archive tooling (for example `/path/to/gau` or `/path/to/waymore`).
  - Keep JavaScript-looking URLs on in-scope hosts; remove fragments and duplicates.
  - Save the result to `raw_js/archived_js_urls.txt`.
  - Merge live and archived URLs into `raw_js/all_js_urls.txt` with `sort -u`.
  - Log the exact archive tool path, raw count, and unique count.
  - artifact: `workspace/<target>/raw_js/archived_js_urls.txt`
  - artifact: `workspace/<target>/raw_js/all_js_urls.txt`
  - log: `workspace/<target>/logs/01-js-discover.log`

Example:

```bash
/path/to/gau "$TARGET" | /usr/bin/grep -Ei '\.js([?#]|$)' | /usr/bin/sort -u \
  > "$BASE/raw_js/archived_js_urls.txt" 2>> "$BASE/logs/01-js-discover.log"
/usr/bin/sort -u "$BASE/raw_js/live_js_urls.txt" "$BASE/raw_js/archived_js_urls.txt" \
  > "$BASE/raw_js/all_js_urls.txt"
/usr/bin/wc -l "$BASE/raw_js/all_js_urls.txt" >> "$BASE/logs/01-js-discover.log" 2>&1
```

### 01.5 Download unique JavaScript

- [ ] `01.5` Download unique JavaScript
  - Read `raw_js/all_js_urls.txt` and fetch each URL with `/usr/bin/curl`,
    following redirects, using a timeout, a standard modern browser User-Agent,
    and a small delay between requests.
  - Save every unique remote JavaScript body under `raw_js/` before checking for
    source maps.
  - Keep responses with a successful status and JavaScript-like content.
    Reject HTML error pages and non-JavaScript bodies, and log each rejection.
  - Hash each body with `/usr/bin/sha256sum`. Keep one file per unique hash.
  - Name files `<host>_<path-slug>_<sha12>.js`; never use raw query strings.
  - Write `raw_js/manifest.tsv` with:
    `sha256`, `bytes`, `http_status`, `content_type`, `source`, `final_url`, `local_path`.
    `source` is `live`, `archived`, or `inline`.
  - Keep failures in the log and continue; do not mark the item complete if zero
    unique JavaScript files were saved.
  - artifact: `workspace/<target>/raw_js/*.js`
  - artifact: `workspace/<target>/raw_js/manifest.tsv`
  - log: `workspace/<target>/logs/01-js-discover.log`

Example for one URL (`JS_URL`); repeat per URL and deduplicate by hash:

```bash
/usr/bin/mkdir -p "$BASE/logs/tmp"
UA='Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36'
/usr/bin/curl -sS -L --max-time 30 -A "$UA" \
  -o "$BASE/logs/tmp/body" \
  -w '%{http_code}\t%{content_type}\t%{url_effective}\n' \
  "$JS_URL" >> "$BASE/logs/01-js-discover.log" 2>&1
/usr/bin/sha256sum "$BASE/logs/tmp/body" >> "$BASE/logs/01-js-discover.log" 2>&1
```

### 01.6 Check for exposed source maps

- [ ] `01.6` Check for exposed source maps
  - Do not make extra ranged requests to find `sourceMappingURL=`. Inspect the
    already-downloaded local JavaScript under `raw_js/` with `/usr/bin/grep`,
    for example:

    ```bash
    /usr/bin/grep -Hno 'sourceMappingURL=[^[:space:]]*' "$BASE"/raw_js/*.js \
      > "$BASE/logs/tmp/sourcemap_refs.txt" 2>> "$BASE/logs/01-js-discover.log"
    ```

  - Inspect only summaries with `/usr/bin/wc -l` or `/usr/bin/head`; never print
    matches to chat. A no-match grep exit status is expected.
  - Resolve each local file to its original URL using `raw_js/manifest.tsv`
    (`local_path` to `final_url`).
  - For every `sourceMappingURL=` reference, skip `data:` values, resolve relative
    and protocol-relative URLs against the JavaScript URL, and probe only public maps.
  - Also probe the conventional `<js-url>.map` candidate for each unique remote
    JavaScript URL.
  - Download publicly accessible maps with `/usr/bin/curl` (same browser
    User-Agent and timeout policy) to `raw_js/sourcemaps/` with safe filenames.
  - Record `js_url`, `map_url`, HTTP status, bytes, and SHA-256 in
    `raw_js/sourcemaps.tsv`; include misses with a zero byte count.
  - Do not attempt authenticated or hidden maps. Log local reference counts,
    probe counts, and hits.
  - artifact: `workspace/<target>/raw_js/sourcemaps.tsv`
  - artifact: `workspace/<target>/raw_js/sourcemaps/`
  - log: `workspace/<target>/logs/01-js-discover.log`

### 01.7 Verify and stop

- [ ] `01.7` Verify outputs and finalize phase 01
  - Count non-zero JS files, total bytes, manifest rows, source maps, and inline blocks.
  - Confirm `01-js-discover.log` is non-zero and contains the final counts.
  - Mark `01.1`–`01.7` as `[x]` only when their artifacts and log entries exist.
  - Reply with counts and paths only; state that phase 01 is complete.
  - Stop. Do not begin analysis.
  - artifact: `workspace/<target>/raw_js/manifest.tsv`
  - artifact: `workspace/<target>/checklist.md`
  - log: `workspace/<target>/logs/01-js-discover.log`

Example verification:

```bash
/usr/bin/find "$BASE/raw_js" -type f -name '*.js' -size +0c | /usr/bin/wc -l
/usr/bin/du -sb "$BASE/raw_js" | /usr/bin/cut -f1
/usr/bin/wc -l "$BASE/raw_js/manifest.tsv"
/usr/bin/wc -c "$BASE/logs/01-js-discover.log"
```

## Failure handling

- If a tool is missing, log it and use a local equivalent. Do not install tools silently.
- If the target is unreachable or no JavaScript is found, leave the affected item `[ ]`,
  record the reason in the log and checklist, and report the blocker.
- Never fabricate URLs, files, hashes, or counts.
