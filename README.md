# Humus AI Agent

A modular, micro-skill-based offensive security and web auditing framework designed to run on top of **OpenCode**. Built to automate reconnaissance, JavaScript static analysis, and vulnerability discovery workflows while preventing LLM context bloat and completion bias.

---

## Core Architecture

* **Micro-Skills Design:** Complex security methodologies are broken down into small, single-purpose Markdown skills (`SKILL.md`).
* **Zero Context Bloat:** Every skill runs in an isolated session (`0%` inherited context). State is passed strictly via the local filesystem (`workspace/<target>/`), never through chat history.
* **Terminal Silence:** CLI tools redirect all raw output to phase logs. The agent inspects only summaries (`wc -l`, `grep`, `jq`) to keep the context window clean.
* **State on Disk & Verification:** Progress is tracked via Markdown checklists (`checklist.md`) and audited by an independent, read-only reviewer skill that verifies non-zero artifacts and logs.

---

## Project Structure

```text
humus/
├── AGENTS.md                   # Global operational rules loaded automatically by OpenCode
├── skills/
│   ├── 01-js-discover/         # Phase 01: Live, inline, archived JS & source map collection
│   ├── 02-js-analyze/          # Phase 02: Static analysis, routes, params, secrets & libraries
│   └── 99-reviewer/            # Read-only filesystem & checklist verification
└── workspace/                  # Isolated per-target outputs (git-ignored)
    └── <target>/
        ├── raw_js/
        ├── analyzed/
        ├── logs/
        ├── reports/
        └── checklist.md
Available SkillsSkillPhaseDescription01-js-discover01Crawls and collects deduplicated live, inline, and archived JavaScript files plus exposed .map source maps.02-js-analyze02Unminifies collected JS locally and extracts categorized API routes, parameters, feature flags, developer comments, high-entropy secrets, and outdated libraries.99-reviewerQAAudits checklist.md against the filesystem to verify non-zero artifacts, logs, and workspace isolation (PASS / FAIL).UsageLaunch OpenCode inside the humus/ directory:Bashcd humus
opencode
Run Phase 01 (Discovery) against an authorized target:PlaintextRun skills/01-js-discover/SKILL.md on target.com
Reset the context window before the next phase:Plaintext/clear
Run Phase 02 (Static Analysis):PlaintextRun skills/02-js-analyze/SKILL.md on target.com
(Optional) Verify completion with the Reviewer:PlaintextRun skills/99-reviewer/SKILL.md on target.com
DisclaimerThis project is intended strictly for authorized security assessments and bug bounty programs. Always ensure you have explicit permission and stay within the defined scope.
