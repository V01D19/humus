---
description: Solve an authorized CTF challenge or HTB/THM machine (foothold + privilege escalation).
agent: build
---

# /ctf — Authorized CTF and HTB/THM Solve

Target, category, or machine:
$ARGUMENTS

## Scope and authorization

- This command is for an isolated lab/CTF target the user has explicitly named
  (an HTB/THM machine IP/host or a local challenge artifact).
- Active exploitation, service login (FTP/SSH), PCAP inspection (`tshark`), shell
  execution, and PrivEsc enumeration (`getcap`, `sudo -l`, SUID, LinPEAS/WinPEAS)
  are allowed **strictly within the authorized lab IP/host**.
- Do not pivot to adjacent hosts, the platform management plane, the public
  internet, or another player's instance.
- **Skip the Gmail login flow.** Do not read `login.md` and do not open the mail
  inbox; this command has no owned bug-bounty account.
- **Skip the Bugcrowd reporting rules.** This is not a bug-bounty submission.
  Produce a reproducible writeup, not a report.

## Required startup

1. Read `agent-briefing.md` and `AGENTS.md` for workspace discipline.
2. Verify `python3 scripts/skill_registry.py check`.
3. Lock the lab target with the CTF preflight gate.

For a networked machine or service:

```bash
python3 scripts/runtime_preflight.py \
  --mode ctf \
  --target "<lab-ip-or-host[:port]>" \
  --root-domain "<lab-ip-or-host>" \
  --scope "<lab-ip-or-host>" \
  --workspace "$PWD" \
  --ensure-session
```

When the target includes a port (`cap.htb:8080`), pass the host alone
(`cap.htb`) to `--root-domain` and `--scope`; preflight returns the parsed
`port` in its JSON output. Bare IPs and `host:port` are accepted in `ctf` mode
only.

For a local, file-based challenge (PCAP, binary, archive, source):

```bash
python3 scripts/runtime_preflight.py \
  --mode ctf \
  --workspace "$PWD" \
  --workspace-only
```

Stop on any gate failure. `--mode ctf` accepts `host:port` and bare IP targets;
`--workspace-only` creates no target tree.

## Skill resolution

Resolve the scenario and load every returned skill before testing:

```bash
python3 scripts/skill_registry.py resolve \
  --scenario "ctf <category/machine>" \
  --mode test \
  --paths-only
```

As soon as a foothold is gained, resolve and load the privilege-escalation
playbook:

```bash
python3 scripts/skill_registry.py resolve \
  --scenario "privilege escalation" \
  --mode test \
  --paths-only
```

Load `ctf-methodology` and `privilege-escalation` from `skills/` or
`.agents/skills/`. Use the `htb-methodology` MCP server (`search_methodology`)
alongside those skills for machine-specific techniques and transferable cards.

## Workflow

1. **Enumerate.** Full TCP `nmap -sC -sV`, targeted UDP, then every non-web
   service (FTP, SSH, SMB, SNMP, Redis, databases). Add vhosts to `/etc/hosts`.
2. **Analyze the web app and artifacts.** Test IDOR/parameter tampering, find
   hidden routes, and download/inspect artifacts. For PCAP use `tshark` and
   `strings`; for archives and binaries review configs, source, and metadata.
3. **Reuse credentials.** Test every discovered username, password, key, hash,
   and token across all open services and local `su`.
4. **Foothold.** SSH or FTP login, or a reverse shell through the vulnerable
   service. Stabilize the TTY with
   `python3 -c 'import pty; pty.spawn("/bin/bash")'` and capture `user.txt`.
5. **Privilege escalation handoff.** Immediately load `privilege-escalation` and
   run the structured Linux/Windows checklist (`sudo -l`, `getcap -r /`,
   SUID/SGID, cron/timers, writable scripts, internal ports, creds, LinPEAS/
   WinPEAS; `whoami /priv` on Windows).
6. **Verify and write up.** Confirm the elevated context (`id` / `whoami`), read
   `root.txt` or the root flag, and write a concise reproducible solve.

## Optional read-only analysis sub-agent

Spawn `ctf-agent` for read-only artifact, file, and PCAP analysis. It inspects
downloaded files, binaries, metadata, `strings`, cleartext credentials, and
endpoints, then returns structured findings. It never edits files, never spawns
sub-agents, and never sends exploit payloads; the orchestrator performs all
exploitation and validation.

## Evidence and output

Save artifacts under `testing/<root>/<subdomain>/` (`scans/`, `evidence/`,
`notes/`, `requests/`). Never write target artifacts to the project root.

Report back:

- Foothold path (service, credential or exploit, exact command).
- `user.txt` proof (redacted where required).
- Privilege-escalation vector (binary/ACL/service/credential and why it works).
- `root.txt` / root flag proof.
- A reproducible writeup in `notes/` covering enumeration, foothold, PrivEsc,
  and proof.
