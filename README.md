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
│   ├── 03-login-process/           # Phase 03: Disposable test accounts & session persistence
│   │   ├── SKILL.md
│   │   └── scripts/
│   │       └── auto_login.py
│   ├── 03b-auth-bypass/            # Phase 03b: Authentication & access-control attacks
│   │   ├── SKILL.md
│   │   └── scripts/
│   │       ├── probe_login.py
│   │       ├── brute_login.py
│   │       ├── bypass_probes.sh
│   │       └── otp_forge.py
│   ├── 03c-2fa-bypass/             # Phase 03c: Second-factor & OTP verification checks
│   │   ├── SKILL.md
│   │   └── scripts/
│   │       ├── otp_matrix.py
│   │       └── flow_checks.sh
│   ├── 03d-403-bypass/             # Phase 03d: 403 & access-control enforcement bypasses
│   │   ├── SKILL.md
│   │   └── scripts/
│   │       ├── bypass403.py
│   │       └── wayback_paths.sh
│   └── 99-reviewer/                # QA: Phase-aware, read-only filesystem & checklist audit
└── workspace/                      # Isolated per-target outputs (git-ignored)
    └── <target>/
        ├── raw_js/
        ├── analyzed/
        ├── logs/
        ├── reports/
        └── checklist.md
```

---

## Available Skills

| Skill | Phase | Description |
| --- | --- | --- |
| `01-js-discover` | 01 | Crawls and collects deduplicated live, inline, and archived JavaScript files, then probes downloaded assets for exposed `.map` source maps. |
| `01b-js-browser-discover` | 01b | Launches a local Playwright Chromium browser to interact safely with the target and capture runtime / lazy-loaded JS chunks directly into `raw_js/`. |
| `02-js-analyze` | 02 | Unminifies collected JS locally, reconstructs exposed source maps, and extracts categorized first-party/third-party API routes, parameters, feature flags, first-party developer comments, redacted high-entropy secrets, and outdated libraries. |
| `03-login-process` | 03 | Registers a disposable test account, verifies it through a temporary mailbox, and persists the session (cookies, bearer token, storage state) for authenticated testing. |
| `03b-auth-bypass` | 03b | Tests authentication and access control on an authorized bug bounty or penetration-test target: policy-gated credential checks, logic and crypto bypasses, proxy/framework parser differentials, session flaws, IDOR, OAuth identity confusion, and LLM guardrail gaps. |
| `03c-2fa-bypass` | 03c | Tests second-factor and OTP verification on an authorized bug bounty or penetration-test target: payload edge cases, code reuse and resend lifecycle, rate-limit and race windows, flow/session confusion, disable, backup-code, and disclosure paths. |
| `03d-403-bypass` | 03d | Tests 403 and access-control enforcement on an authorized bug bounty or penetration-test target: baseline denial fingerprinting, proxy/IP/host header trust, path and encoding differentials, method and parameter handling, archived/discovered routes, and clean confirmation of real bypasses. |
| `99-reviewer` | QA | Independently audits `checklist.md` against the filesystem for active phases to verify non-zero artifacts, logs, and workspace isolation (`PASS` / `FAIL`). |

---

## Prerequisites

* OpenCode CLI
* Local recon and parsing tools: `katana`, `gau` / `waymore`, `curl`, `js-beautify` / `prettier`, `python3`
* Playwright (for `01b-js-browser-discover` and `03-login-process`):

```bash
pip install playwright
playwright install chromium
```

* `python3-requests`, `curl`, and the Kali wordlists under
  `/usr/share/wordlists/metasploit/` (for `03b-auth-bypass`)
* Optional for `03d-403-bypass`: `ffuf`, `dirsearch`, or `feroxbuster` for
  policy-gated content discovery (the native scripts use only the Python
  standard library and `curl`)

---

## Usage

Launch OpenCode inside the `humus/` directory:

```bash
cd humus
opencode
```

Run Phase 01 (Static Discovery) against an authorized target:

```text
Run skills/01-js-discover/SKILL.md on target.com
```

Reset the context window:

```text
/clear
```

(Optional) Run Phase 01b (Browser Lazy-JS Discovery) to capture runtime chunks:

```text
Run skills/01b-js-browser-discover/SKILL.md on target.com
```

Add `--headless false` to watch the browser interact with the target live.

Reset the context window and run Phase 02 (Static Analysis):

```text
/clear
Run skills/02-js-analyze/SKILL.md on target.com
```

(Optional) Create a disposable test session with Phase 03:

```text
/clear
Run skills/03-login-process/SKILL.md on target.com
```

(Optional) Run Phase 03b against an in-scope bug bounty or pentest target:

```text
/clear
Run skills/03b-auth-bypass/SKILL.md on target.com
```

(Optional) Run Phase 03c for second-factor and OTP verification checks:

```text
/clear
Run skills/03c-2fa-bypass/SKILL.md on target.com
```

(Optional) Run Phase 03d for 403 and access-control bypass checks:

```text
/clear
Run skills/03d-403-bypass/SKILL.md on target.com
```

(Optional) Verify completion with the Reviewer:

```text
/clear
Run skills/99-reviewer/SKILL.md on target.com
```

---

## Disclaimer

This project is intended strictly for authorized security assessments, CTF
competitions, and bug bounty programs within their published scope. Always ensure
you have explicit permission and stay within the defined scope. The credential,
brute-force, and bypass techniques in `03b-auth-bypass`, `03c-2fa-bypass`, and
`03d-403-bypass` must never be pointed at a system you do not own or have written
authorization to test.
