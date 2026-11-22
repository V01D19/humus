# Humus AI Agent

A modular, micro-skill-based offensive security and web auditing framework designed to run on top of **OpenCode**. Built to automate reconnaissance, runtime and static JavaScript analysis, and vulnerability discovery workflows while preventing LLM context bloat and completion bias.

---

## Core Architecture

* **Micro-Skills Design:** Complex security methodologies are broken down into small, single-purpose Markdown skills (`SKILL.md`).
* **Zero Context Bloat:** Every skill runs in an isolated session (`0%` inherited context). State is passed strictly via the local filesystem (`workspace/<target>/`), never through chat history.
* **Terminal Silence:** CLI tools and scripts redirect raw output to phase logs. The agent inspects only summaries (`wc -l`, `grep`, `jq`) to keep the context window clean.
* **State on Disk & Verification:** Progress is tracked via Markdown checklists (`checklist.md`) and audited by an independent, phase-aware, read-only reviewer skill.

---

## Project Structure

```text
humus/
├── AGENTS.md                       # Global operational rules loaded automatically by OpenCode
├── skills/
│   ├── 01-js-discover/             # Phase 01: Live, inline, archived JS & source map collection
│   ├── 01b-js-browser-discover/    # Phase 01b: Runtime & lazy-loaded JS capture via Playwright
│   │   ├── SKILL.md
│   │   └── scripts/
│   │       └── capture_lazy_js.py
│   ├── 02-js-analyze/              # Phase 02: Local static analysis & structured reporting
│   └── 99-reviewer/                # QA: Phase-aware, read-only filesystem & checklist audit
└── workspace/                      # Isolated per-target outputs (git-ignored)
    └── <target>/
        ├── raw_js/
        ├── analyzed/
        ├── logs/
        ├── reports/
        └── checklist.md
Available SkillsSkillPhaseDescription01-js-discover01Crawls and collects deduplicated live, inline, and archived JavaScript files, then probes downloaded assets for exposed .map source maps.01b-js-browser-discover01bLaunches a local Playwright Chromium browser to interact safely with the target and capture runtime / lazy-loaded JS chunks directly into raw_js/.02-js-analyze02Unminifies collected JS locally, reconstructs exposed source maps, and extracts categorized first-party/third-party API routes, parameters, feature flags, first-party developer comments, redacted high-entropy secrets, and outdated libraries.99-reviewerQAIndependently audits checklist.md against the filesystem for active phases to verify non-zero artifacts, logs, and workspace isolation (PASS / FAIL).PrerequisitesOpenCode CLILocal recon & parsing tools (e.g., katana, gau / waymore, curl, js-beautify / prettier, python3)Playwright (for 01b-js-browser-discover):Bashpip install playwright
playwright install chromium
UsageLaunch OpenCode inside the humus/ directory:Bashcd humus
opencode
Run Phase 01 (Static Discovery) against an authorized target:PlaintextRun skills/01-js-discover/SKILL.md on target.com
Reset the context window:Plaintext/clear
(Optional) Run Phase 01b (Browser Lazy-JS Discovery) to capture runtime chunks:PlaintextRun skills/01b-js-browser-discover/SKILL.md on target.com
(Add with --headless false to watch the browser interact with the target live.)Reset the context window and run Phase 02 (Static Analysis):Plaintext/clear
Run skills/02-js-analyze/SKILL.md on target.com
(Optional) Verify completion with the Reviewer:Plaintext/clear
Run skills/99-reviewer/SKILL.md on target.com
DisclaimerThis project is intended strictly for authorized security assessments and bug bounty programs. Always ensure you have explicit permission and stay within the defined scope.
