---
id: ctf-methodology
name: CTF Methodology
description: "Full-machine and Jeopardy CTF workflow: enumeration, foothold, privilege-escalation handoff and proof."
aliases: [ctf, capture-the-flag, htb, hackthebox, machine, lab]
triggers: [ctf, capture the flag, ctf challenge, flag, htb, hackthebox, thm, machine, pcap, foothold, pwn, reversing, forensics, crypto challenge]
route: ctf
---

# CTF Methodology

Playbook for authorized Hack The Box / TryHackMe machines and Jeopardy-style CTF
challenges. It covers both a full foothold-plus-privilege-escalation machine and a
single-artifact challenge (PCAP, binary, crypto, forensics).

## Authorization boundary

- Active exploitation, SSH/FTP login, PCAP analysis, password cracking, reverse
  shells, and fuzzing ARE authorized **only** on the isolated lab/CTF target the
  user has explicitly provided.
- That authorization does not extend to the user's own infrastructure, the
  internet, third-party hosts, or any host that merely resolves to the lab range.
- Treat the lab IP/host as exact scope. Never pivot to adjacent hosts, the
  platform's management plane, or other players' instances.
- Keep testing non-destructive to shared platform services. Snapshot or restore
  the machine if the platform offers it.

## When to use

- A full HTB/THM machine with a foothold and a privilege-escalation objective.
- A Jeopardy challenge: web, pwn, reversing, forensics, crypto, or misc.
- Any task where the goal is a `user.txt` / `root.txt` / challenge flag.

## Preconditions

1. The user has named the authorized lab IP/host and, for machines, the platform.
2. `runtime_preflight.py --mode ctf` has passed and created the testing tree.
3. For local file challenges, `--workspace-only` has passed instead.
4. The `privilege-escalation` skill is available for the post-foothold handoff.

## Workflow

### 1. Network and service enumeration

- Start with a full TCP scan, then a targeted UDP pass:
  - `nmap -sC -sV -oA scans/<host>-tcp <host>`
  - `nmap -sU --top-ports 50 -oA scans/<host>-udp <host>`
- Enumerate every open service, not just HTTP: FTP, SSH, SMB, SNMP, Redis,
  databases, mail, and any custom port.
- If the platform gives a hostname, add it to `/etc/hosts` and check for virtual
  hosts (`Host:` header) against the same IP.
- Record ports, versions, banners, and anonymous/guest access in `notes/`.

### 2. Web and artifact analysis

- Map the web app: routes, parameters, IDOR/parameter tampering, hidden routes,
  default credentials, and exposed files (`robots.txt`, `.git`, backups, configs).
- Download and inspect every artifact the challenge provides:
  - PCAP: `tshark -r capture.pcap -V`, `tshark -r capture.pcap -z follow,tcp,ascii,0`,
    `strings capture.pcap`, and export objects.
  - Archives/backups: list, extract, and review source, configs, and secrets.
  - Binaries: `file`, `strings`, `checksec`, and metadata before deeper reversing.
- Look for cleartext credentials, tokens, endpoints, and internal hostnames in
  artifacts, then feed them into the next step.

### 3. Credential reuse

- Collect every discovered username, password, key, hash, and token.
- Automatically test each credential across **all** open services: FTP, SSH, SMB,
  web logins, database logins, and local `su`.
- Try username-as-password, default pairs, and hash cracking where the challenge
  authorizes it (`john`, `hashcat`) before brute force.
- Never spray beyond the isolated lab target. Record each attempt and result.

### 4. Foothold and shell stabilization

- Prefer the simplest working login: SSH with a recovered key or password, then
  FTP/SMB write access that leads to code execution.
- Otherwise deliver a reverse shell through the vulnerable service, using a
  listener on the lab-facing interface.
- Stabilize the TTY immediately:
  - `python3 -c 'import pty; pty.spawn("/bin/bash")'`
  - `Ctrl-Z`, `stty raw -echo; fg`, `export TERM=xterm`.
- Capture `user.txt` (or the user-level flag) as proof and save it under
  `evidence/` with the exact command and timestamp.

### 5. Privilege escalation handoff

- As soon as a foothold is stable, **immediately trigger and load the
  `privilege-escalation` skill**:
  - `python3 scripts/skill_registry.py resolve --scenario "privilege escalation" --mode test --paths-only`
- Do not improvise privilege escalation from memory. Follow the structured
  checklist and safe escalation ladder in that skill.
- Record the current user, groups, and host facts before escalating.

### 6. Verification and writeup

- Confirm the elevated context (`id` / `whoami`) and read `root.txt` (or the
  root flag) cleanly.
- Capture both proofs and the exact commands in `evidence/`.
- Write a concise, reproducible solve in `notes/`: enumeration, foothold,
  privilege-escalation vector, and proof. Another researcher must be able to
  repeat it from a fresh instance.

## Evidence discipline

- Save raw command output and artifacts under `evidence/`, `scans/`, and
  `requests/`.
- One proof per objective: `user.txt` and `root.txt` (or challenge flag).
- Redact platform tokens, session cookies, and any real user data.
- Never dump more than the minimum proof required by the challenge.

## Exit criteria

- Foothold documented with the exact vector and command.
- `user.txt` proof captured.
- Privilege-escalation vector documented and verified.
- `root.txt` / flag proof captured.
- Reproducible writeup present in `notes/`.
