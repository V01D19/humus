# Humus — Global Agent Rules

These rules apply to every skill in `skills/` and every target under `workspace/`.
Read this file before starting any phase.

## 1. Authorization and safety

- Audit only targets for which the user has explicit written authorization.
- Stay strictly inside the agreed scope. Record and skip out-of-scope hosts.
- Discovery is read-only: use `GET`/`HEAD`, follow redirects, and rate-limit requests.
- Never exploit, fuzz, brute-force, bypass authentication, or send destructive requests.
- Do not execute downloaded JavaScript or open it in a browser.
- Treat source maps, tokens, and credentials as sensitive. Redact values in chat and reports.
- If authorization or scope is unclear, stop and ask the user.

## 2. Workspace isolation

- `skills/` is read-only. Never save outputs, logs, reports, downloads, or target data inside it.
- All target data goes under:
  `workspace/<target>/{raw_js,analyzed,logs,reports}`
- Progress is tracked in `workspace/<target>/checklist.md`.
- Normalize `<target>` to a lowercase hostname (letters, digits, dots, hyphens only).
  Reject values containing `/`, `..`, whitespace, or shell metacharacters.
- Never reuse one target's directory for another target.
- Do not commit target data to version control.

## 3. Terminal silence (context protection)

- Never print raw tool output, file contents, or large files to stdout.
- Redirect every command's output to a log:
  `some-tool --flags >> "workspace/$TARGET/logs/<step>.log" 2>&1`
  Use `>` only for the first write to a new log; append afterwards.
- Inspect artifacts only through summaries, for example:
  `wc -l`, `wc -c`, `head -n 20`, `grep -c`, `sort -u | wc -l`, `jq 'length'`.
- Do not use `cat` on artifacts, and never paste JS, HTML, JSON, or log blobs into chat.
- Keep chat replies short: counts, paths, and a brief interpretation. No raw evidence.

## 4. State on disk

- `workspace/<target>/checklist.md` is the only source of truth for progress.
- Create the checklist at the start of a phase if it does not exist; never overwrite an existing one.
- Use this item format so the reviewer can verify paths:

  ```markdown
  - [ ] `01.1` Initialize workspace
    - artifact: `workspace/<target>/raw_js/`
    - log: `workspace/<target>/logs/01-js-discover.log`
  ```

- Mark an item `[x]` only after every listed artifact exists and is non-zero.
  For a directory, require at least one non-zero regular file inside it.
- If work is incomplete or blocked, leave the item `[ ]` and add a short note.
- Resume by reading the checklist and filesystem, not by relying on chat history.
- Never delete evidence. If something is superseded, keep it and note why.

## 5. Single-skill scope

- Execute only the skill the user requested.
- Before starting: read this file, the requested `SKILL.md`, and the existing checklist.
- After finishing: update the checklist, verify artifacts, write the phase log,
  reply with a short summary, and stop.
- Do not chain into the next phase. The user will `/clear` context and invoke the next skill.
- Do not perform phase 02 work during phase 01, or reviewer work during either phase.

## 6. Logging

- Log files are append-only within a phase and are named:
  `01-js-discover.log`, `02-js-analyze.log`, and `99-reviewer.log` (if used).
- Each run starts with a header: UTC timestamp, target, skill, and step.
- Keep command errors in the log; summarize only their impact in chat.
- Redact cookies, authorization headers, tokens, and secret values from logs.
- A phase is not complete if its log is empty.

## 7. Findings handling

- Distinguish confirmed observations from candidates and hypotheses.
- Do not validate, replay, or use discovered secrets.
- Reports must be factual, reproducible from local artifacts, and include limitations.
- Include severity and confidence only where the evidence supports it.
