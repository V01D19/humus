---
name: reviewer
description: Audits checklist completion and verifies output artifacts.
---

# Reviewer

## Objective

Independently verify that the target's checklist is complete and that every
checked item is backed by a non-zero artifact and log on disk.

## Inputs

- `workspace/<target>/checklist.md`
- The artifact and log paths referenced by each checklist item
- The target workspace filesystem
- Optional phase scope: `01`, `02`, or `all`. If omitted, infer the scope from
  the phases present in `checklist.md`.

## Rules

- This skill is read-only. Do not modify the checklist, artifacts, or phase logs.
- Do not rerun discovery or analysis, and do not fix missing outputs.
- Do not trust chat history or prior claims. Verify the filesystem.
- Do not print file contents; report only status and missing paths.
- Reject any target path containing `..` or escaping `workspace/`.

## Procedure

1. **Resolve the target.**
   Confirm `workspace/<target>/checklist.md` exists. If it does not, write
   `FAIL: missing checklist workspace/<target>/checklist.md` to
   `workspace/<target>/logs/review_status.txt` and stop. If the logs directory is
   also missing, report the failure in chat without creating unrelated paths.

2. **Parse the checklist and detect phases.**
   - Collect every `- [x]` item as checked and every `- [ ]` item as unchecked.
   - Read the `artifact:` and `log:` paths listed beneath each item.
   - Detect phase presence from checklist item IDs (`01.x`, `02.x`). A heading
     alone does not count as a present phase.
   - Treat an item with no artifact path as missing evidence.

3. **Verify every checked item in scope.**
   Determine the selected phase scope using Step 4, then for each `[x]` item in
   that scope:
   - Every referenced path must exist inside `workspace/<target>/`.
   - A referenced file must be a regular file with size greater than zero.
   - A referenced required directory must contain at least one non-zero regular file.
   - A referenced optional collection directory may be empty or contain no
     non-zero regular files when its paired probe/tracking file exists and is
     non-zero, confirming the step ran.
     The known mapping is `raw_js/sourcemaps/` paired with
     `raw_js/sourcemaps.tsv`; accept another optional directory only when the
     checklist names an equivalent non-zero tracker.
   - If an optional directory is empty or has no non-zero regular files and its
     tracker is missing or zero, mark the directory artifact missing.
   - A referenced log must be non-zero and must be a file.
   - Symlinks must resolve inside the target workspace.
   - Record the item ID and path for any missing, empty, or escaping path.

4. **Select the phase scope and verify required outputs.**
   - Accept an optional phase input of `01`, `02`, or `all`.
   - If no phase is specified, verify only the phases with at least one checklist
     item present in `checklist.md`. For example, if only Phase 01 items exist,
     do not require Phase 02 artifacts or fail because `analyzed/` and
     `js_audit_summary.md` do not exist yet.
   - If `01` is specified, verify only Phase 01. If `02` is specified, verify
     only Phase 02. If `all` is specified, verify both phases.
   - An explicitly requested phase that is absent from the checklist is a missing
     item. For `all`, both phase scopes must be present in the checklist.
   - Even if a checklist item is missing, confirm these core artifacts for each
     phase in scope:
     - Phase 01: at least one non-zero `raw_js/*.js` file, a non-zero
       `raw_js/manifest.tsv`, and a non-zero `logs/01-js-discover.log`.
     - Phase 02: at least one non-zero file under `analyzed/`, a non-zero
       `reports/js_audit_summary.md`, and a non-zero `logs/02-js-analyze.log`.
   - Any required output that is absent or zero bytes is missing.
   - Do not require artifacts for phases outside the selected scope.

5. **Treat unchecked items as missing within scope.**
   Every `[ ]` item in the selected phase scope is a missing item, even if its
   files happen to exist. Do not count unchecked items outside the selected scope.

6. **Check isolation.**
   - No target artifacts, downloads, logs, or reports may exist under `skills/`.
   - No referenced path may resolve outside `workspace/<target>/`.
   - Flag violations as missing/invalid evidence.

7. **Decide the result.**
   - `PASS` only when, within the selected phase scope, there are zero unchecked
     items, zero missing or empty artifacts, zero empty logs, and no isolation
     violations.
   - Otherwise `FAIL: <missing items>` where `<missing items>` is a
     comma-separated list of item IDs and missing paths.

8. **Write the status.**
   Write exactly one line to `workspace/<target>/logs/review_status.txt`:

   ```text
   PASS
   ```

   or:

   ```text
   FAIL: 02.4 (missing workspace/<target>/analyzed/extracted/parameters.txt), 02.7 (empty workspace/<target>/logs/02-js-analyze.log)
   ```

   Use `printf '%s\n' "..." > ...` so the file is replaced on each review.

9. **Reply and stop.**
   Reply with the same `PASS` or `FAIL: ...` line and nothing else.
   Do not begin remediation.

## Completion criteria

- [ ] `review_status.txt` exists and is non-zero.
- [ ] The status reflects the actual filesystem, not prior claims.
- [ ] No files outside `workspace/<target>/logs/review_status.txt` were modified.
