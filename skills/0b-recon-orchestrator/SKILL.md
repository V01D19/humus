---
name: recon-orchestrator
description: Run a full recon pass on an authorized bug bounty target by chaining the individual recon skills in order, writing everything to recon/$TARGET/. Use when asked to "run recon", "do full recon", or "map the attack surface" on a target, without naming a specific recon step. Does not replace the individual skills — it just sequences them.
---

# Recon Orchestrator

Each recon step lives in its own skill so it can be run, re-run, or debugged independently. This skill exists only to sequence them for a standard full pass — load and follow each referenced skill in turn rather than reimplementing its steps here.

## Before starting

1. Confirm the target domain is listed as in-scope by the program (read the program's scope page in full — note the out-of-scope list too, it's the common trap).
2. Run **recon-target-scoring** first if this is a new target you haven't already decided to commit time to. Skip the rest of this pipeline on a hard-kill or a low score.

## Standard sequence

| Order | Skill | Produces |
|---|---|---|
| 1 | `recon-subdomain-enum` | `subdomains.txt` |
| 2 | `recon-live-hosts` | `live-hosts.txt` |
| 3 | `recon-tech-stack` | stack ID + priority bug classes (run in parallel with 4–7, doesn't block them) |
| 4 | `recon-url-discovery` | `urls.txt` |
| 5 | `recon-nuclei-sweep` | `nuclei.txt` |
| 6 | `recon-port-scan` | `open-ports.txt` |
| 7 | `recon-source-disclosure` | `disclosure-hits.txt`, recovered source dumps |
| 8 | `recon-surface-triage` | `candidates/*.txt` (needs `urls.txt` from step 4) |
| 9 | `recon-js-analysis` | `js-secrets.txt`, `js-endpoints.txt` (needs `urls.txt` from step 4) |
| 10 | `recon-dir-fuzzing` | `ffuf-*.json` (optional — more intrusive, confirm scope allows active fuzzing first) |
| 11 | `recon-github-dorking` | `github-dorks.txt` (independent of the rest — can run anytime once the org handle is known) |

Steps 3, 7, 9, 10, 11 can run in parallel with each other once step 2 (`live-hosts.txt`) exists, since they don't depend on each other's output. Steps 4, 5, 6 all depend only on step 2 and can also run in parallel.

## After the pass

Hand the output directory to whichever hunting/triage skill comes next (e.g. a vuln-testing skill keyed off `candidates/*.txt` and the stack ID from step 3). If the target is worth continued attention, set up **recon-monitoring** so new attack surface doesn't require a full manual re-run.

## Notes

- This orchestrator is a sequencing aid, not a script — each linked skill owns its own tool checks, scope guards, and output format. Load the actual skill before running its step rather than guessing its commands from this table.
- If a step's prerequisite tool is missing, that step degrades gracefully (see each skill's own notes) rather than blocking the rest of the pipeline — note what was skipped when reporting recon coverage.
