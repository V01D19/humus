---
name: js-analyze
description: Performs static analysis on downloaded JavaScript files.
---

# JS Static Analysis

## Input contract

- Target evidence must come **only** from `workspace/<target>/raw_js/`.
  Read `checklist.md` solely for progress state and `AGENTS.md` solely for global policy.
- Zero reliance on prior chat history, previous summaries, or memory.
  If it is not on disk under `raw_js/`, it does not exist.
- Do not fetch remote code and do not execute JavaScript.
- If `raw_js/` is missing or contains no non-zero `.js` files, stop and report
  that phase 01 is incomplete. Do not invent inputs.

## Read first

1. `AGENTS.md`
2. `workspace/<target>/checklist.md`
3. `workspace/<target>/raw_js/manifest.tsv` (if present)

## Output contract

| Path | Contents |
| --- | --- |
| `workspace/<target>/analyzed/*.js` | Formatted or beautified copies |
| `workspace/<target>/analyzed/extracted/routes.txt` | Unique API routes and endpoints |
| `workspace/<target>/analyzed/extracted/routes_evidence.tsv` | File and line evidence for routes |
| `workspace/<target>/analyzed/extracted/parameters.txt` | Query, body, header, and path parameters |
| `workspace/<target>/analyzed/extracted/feature_flags.txt` | Feature flags and experiment keys |
| `workspace/<target>/analyzed/extracted/comments.md` | Developer comments and notes |
| `workspace/<target>/analyzed/findings/secrets_candidates.md` | Redacted secret candidates |
| `workspace/<target>/analyzed/findings/outdated_libraries.md` | Outdated library evidence |
| `workspace/<target>/reports/js_audit_summary.md` | Structured audit report |
| `workspace/<target>/logs/02-js-analyze.log` | Phase log |
| `workspace/<target>/checklist.md` | Updated phase 02 checklist |

## Rules

- Never modify or delete files in `raw_js/`.
- Keep raw and analyzed files separate; preserve relative filenames.
- Do not include full secret values in any output. Show at most the first four and
  last four characters, or only a length and hash.
- Do not validate, replay, or use discovered secrets.
- Use local tooling only. Do not upload target code to external services.
- Keep all command output in the phase log; chat replies contain counts and paths only.
- For `02.3`–`02.7`, never load full JavaScript files into the LLM context.
  Run fast local `rg`/`grep` commands or short, single-purpose local Python/Bash
  scripts against `analyzed/`; inspect only counts, `file:line` matches, and
  bounded snippets. Use a local Python script for Shannon entropy. Do not build
  a reusable orchestrator or CLI wrapper.
- Empty-result handling: if any of `02.3`–`02.8` legitimately finds zero results,
  still create every expected output file and write exactly one placeholder line,
  `# None found - <UTC timestamp>`, so the artifact is non-zero. Zero findings is
  a valid result; an absent or empty file is a failure.

## Checklist

### 02.1 Verify the corpus

- [ ] `02.1` Verify the corpus and initialize phase 02
  - Confirm `raw_js/` exists and count non-zero `.js` files.
  - Check `manifest.tsv` row count and note any files missing from the manifest.
  - Append phase 02 items to `checklist.md` if they are absent; do not overwrite phase 01.
  - Write a start header and corpus counts to the phase log.
  - artifact: `workspace/<target>/raw_js/manifest.tsv`
  - artifact: `workspace/<target>/checklist.md`
  - log: `workspace/<target>/logs/02-js-analyze.log`

Example:

```bash
BASE="workspace/$TARGET"
find "$BASE/raw_js" -type f -name '*.js' -size +0c | wc -l
wc -l "$BASE/raw_js/manifest.tsv"
printf '[%s] phase=02 step=init target=%s\n' "$(date -u +%FT%TZ)" "$TARGET" \
  >> "$BASE/logs/02-js-analyze.log"
```

### 02.2 Format and unminify

- [ ] `02.2` Format and unminify collected JavaScript
  - Use a local formatter such as `prettier --parser babel` or `js-beautify`.
  - Write formatted copies under `analyzed/`, mirroring the `raw_js/` structure.
  - Do not format `.map` files as JavaScript. If a map contains `sourcesContent`,
    you may reconstruct original sources under `analyzed/from_maps/`.
  - Record per-file failures in the log. If a file cannot be formatted, keep a copy
    and mark it as unformatted; do not silently skip it.
  - Confirm every non-zero raw `.js` file has a corresponding analyzed file.
  - artifact: `workspace/<target>/analyzed/`
  - log: `workspace/<target>/logs/02-js-analyze.log`

### 02.3 Extract API routes and endpoints

- [ ] `02.3` Extract API routes and endpoints
  - Use local `rg`/`grep` or a short local script against `analyzed/`; do not load
    full JavaScript files into context.
  - Search formatted files for `fetch(`, `axios`, `XMLHttpRequest`, `.open(`,
    `WebSocket(`, `EventSource(`, GraphQL operations, and URL/path literals.
  - Include absolute URLs, `/api/...` paths, template literals, and versioned paths.
  - Normalize hosts and paths; strip fragments; deduplicate.
  - Separate extracted URLs into two scopes before writing output:
    - **First-Party / Target Routes**: relative paths such as `/api/...` and
      absolute URLs belonging to the target domain or its subdomains, plus
      directly invoked backend APIs.
    - **Third-Party / Vendor URLs**: external APIs and integrations.
  - Exclude standard vendor documentation, license, and specification domains
    from `routes.txt` entirely so they do not inflate the route count. At minimum
    exclude `w3.org`, `developer.mozilla.org`, `bugzilla.mozilla.org`,
    `github.com`, `gsap.com`, `npmjs.com`, and `creativecommons.org`, including
    their subdomains.
  - Assign each unique route one primary category: `Auth`, `Admin`, `User`,
    `GraphQL`, `Internal/Debug`, or `Other`.
  - Categorize by path and operation keywords: `Auth` (`auth`, `login`, `logout`,
    `oauth`, `token`, `session`, `sso`, `password`, `mfa`), `Admin` (`admin`,
    `manage`, `console`, `staff`), `User` (`user`, `account`, `profile`, `me`,
    `settings`), `GraphQL` (`graphql`, `gql`), and `Internal/Debug` (`debug`,
    `internal`, `actuator`, `metrics`, `health`, `test`, `dev`, localhost or
    private IPs). Use `Other` when nothing matches.
  - When a route matches multiple categories, prefer the most specific in this
    order: `Internal/Debug` > `GraphQL` > `Auth` > `Admin` > `User` > `Other`.
  - Write unique routes to `analyzed/extracted/routes.txt` as two top-level
    sections: `# First-Party / Target Routes` and `# Third-Party / Vendor URLs`.
    Under each section, group routes under `## <Category>` comment headings with
    one deduplicated route per line. Section and category headings are comments;
    recover the raw list with `grep -v '^#'`.
  - Write `category`, `route`, `file`, `line`, and a short `context` snippet for
    every included route to `analyzed/extracted/routes_evidence.tsv`.
  - Log pattern counts, excluded vendor-documentation URL counts, total unique
    routes, counts per scope, and counts per category.
  - artifact: `workspace/<target>/analyzed/extracted/routes.txt`
  - artifact: `workspace/<target>/analyzed/extracted/routes_evidence.tsv`
  - log: `workspace/<target>/logs/02-js-analyze.log`

### 02.4 Extract parameters

- [ ] `02.4` Extract parameters
  - Collect query keys, JSON body keys, form fields, custom headers, cookies,
    path parameters (`:id`, `{id}`), and GraphQL variables.
  - Separate parameter names by location: query, body, header, cookie, path.
  - Deduplicate while preserving the first source location.
  - Write the result to `analyzed/extracted/parameters.txt`.
  - Log total names and per-location counts.
  - artifact: `workspace/<target>/analyzed/extracted/parameters.txt`
  - log: `workspace/<target>/logs/02-js-analyze.log`

### 02.5 Extract feature flags

- [ ] `02.5` Extract feature flags and experiment keys
  - Search for `feature`, `flag`, `toggle`, `enable`, `experiment`, `variant`,
    `rollout`, `__FEATURES__`, `window.__ENV__`, and SDK names such as LaunchDarkly,
    Unleash, GrowthBook, and Split.
  - Record the flag key, source file, line, and surrounding condition when available.
  - Write unique keys and evidence to `analyzed/extracted/feature_flags.txt`.
  - Log the number of keys and source files.
  - artifact: `workspace/<target>/analyzed/extracted/feature_flags.txt`
  - log: `workspace/<target>/logs/02-js-analyze.log`

### 02.6 Extract developer comments

- [ ] `02.6` Extract developer comments
  - Search formatted files for `TODO`, `FIXME`, `HACK`, `XXX`, `BUG`, `NOTE`,
    `SECURITY`, `internal`, `staging`, `admin`, and ticket references.
  - Include comments from reconstructed source-map sources when available.
  - Exclude comments originating from known third-party/vendor libraries in both
    `analyzed/` and `analyzed/from_maps/`, including `gsap`, `ScrollTrigger`,
    `popper`, `jquery`, `bootstrap`, `swiper`, `lottie`, `core-js`, and `select2`.
    Identify vendor files by path or filename, banner and license headers, and
    library identifiers; skip comments from files that are predominantly vendor
    code.
  - Note that minification may remove comments; record that limitation.
  - Write first-party findings with file, line, and comment text to
    `analyzed/extracted/comments.md`; focus strictly on first-party application
    code comments.
  - If zero first-party comments remain after vendor exclusion, write exactly
    `# None found - <UTC timestamp>` and log the skipped vendor comment count.
  - Redact credentials or personal data if a comment contains them.
  - Log first-party comment count and skipped vendor comment count.
  - artifact: `workspace/<target>/analyzed/extracted/comments.md`
  - log: `workspace/<target>/logs/02-js-analyze.log`

### 02.7 Flag secret and high-entropy candidates

- [ ] `02.7` Flag hardcoded secrets and high-entropy strings
  - Search for common token formats: AWS, Google, Stripe, Slack, GitHub, GitLab,
    JWTs, private-key headers, bearer tokens, and basic-auth assignments.
  - Add heuristics for suspicious variable names (`apiKey`, `secret`, `token`,
    `password`, `clientSecret`) and string literals of 20+ characters.
  - Compute Shannon entropy for long strings with a short local Python script
    over `analyzed/`; flag values above roughly 4.5, excluding hashes, asset names,
    and obvious placeholders. Do not paste candidate strings into chat.
  - Write `analyzed/findings/secrets_candidates.md` with pattern, file, line,
    confidence, and a redacted value. Never write the full value.
  - Do not validate or use any candidate. Log candidate counts by pattern.
  - artifact: `workspace/<target>/analyzed/findings/secrets_candidates.md`
  - log: `workspace/<target>/logs/02-js-analyze.log`

### 02.8 Flag outdated third-party libraries

- [ ] `02.8` Flag outdated third-party libraries
  - Identify libraries and versions from banners, `VERSION` strings, module names,
    source-map metadata, and embedded package identifiers.
  - Compare detected versions against known release and end-of-life information
    using local/offline knowledge.
  - Write `analyzed/findings/outdated_libraries.md` with library, detected version,
    evidence location, known risk, and confidence.
  - Do not claim a vulnerability without evidence; label uncertain matches.
  - Log libraries detected and how many appear outdated.
  - artifact: `workspace/<target>/analyzed/findings/outdated_libraries.md`
  - log: `workspace/<target>/logs/02-js-analyze.log`

### 02.9 Write the structured report

- [ ] `02.9` Write the audit summary report
  - Create `reports/js_audit_summary.md` with these sections:
    - Scope and inputs
    - Corpus statistics (files, bytes, unique hashes)
    - Methodology and tooling
    - API routes and endpoints
    - Parameters
    - Feature flags
    - Developer comments
    - Secret candidates (redacted)
    - Outdated libraries
    - Limitations and false-positive notes
    - Recommended manual verification steps
  - In the API routes section, summarize route counts by category.
  - Cite local artifact paths for every finding. Do not include raw secret values
    or large code excerpts.
  - Keep conclusions evidence-based and clearly separate candidates from confirmed issues.
  - artifact: `workspace/<target>/reports/js_audit_summary.md`
  - log: `workspace/<target>/logs/02-js-analyze.log`

### 02.10 Verify and stop

- [ ] `02.10` Verify outputs and finalize phase 02
  - Confirm every output above exists and is non-zero.
  - If any of `02.3`–`02.8` found zero results, confirm its expected file exists
    and contains the single placeholder line `# None found - <UTC timestamp>`.
    A zero-result placeholder is a valid non-zero artifact, not a failure.
  - Append final counts and completion status to the phase log.
  - Mark `02.1`–`02.10` as `[x]` only when their artifacts and log entries exist.
  - Reply with a short summary: file count, route count, flag count, secret candidate
    count, outdated library count, and report path.
  - Stop. Do not run the reviewer unless the user asks for it.
  - artifact: `workspace/<target>/reports/js_audit_summary.md`
  - artifact: `workspace/<target>/checklist.md`
  - log: `workspace/<target>/logs/02-js-analyze.log`

## Failure handling

- If a formatter or extraction tool is unavailable, log it and use a local equivalent.
  Do not install tools silently.
- If an output cannot be produced, leave the item `[ ]`, note the reason in the
  checklist and log, and report the blocker.
- Never fabricate routes, parameters, flags, comments, secrets, versions, or counts.
