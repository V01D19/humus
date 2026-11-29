---
id: privilege-escalation
name: Privilege Escalation
description: "Structured Linux and Windows privilege-escalation checklist and safe escalation ladder."
aliases: [privesc, priv-esc, privilege-escalation, root, lpe]
triggers: [privesc, privilege escalation, root, user.txt, root.txt, suid, capabilities, getcap, sudo, linpeas, winpeas, gtfobins]
route: privesc
---

# Privilege Escalation

Structured, low-risk privilege-escalation playbook for an isolated lab/CTF host
after a foothold. Enumerate first, confirm one vector, escalate, and prove it.

## Authorization boundary

- Run this only on the isolated lab/CTF host the user authorized.
- Local enumeration commands are safe; exploit steps must stay non-destructive to
  shared platform services.
- Never exfiltrate more than the objective flag/`root.txt` and the minimum proof.

## When to use

- A foothold shell is stable and the objective is `root` / Administrator.
- A CTF machine or challenge requires local privilege escalation.
- Triggered automatically by `ctf-methodology` after `user.txt`.

## Safe escalation ladder

1. Identify the current context.
2. Enumerate low-risk, read-only facts.
3. Pick the single most promising vector.
4. Confirm it with the smallest possible action.
5. Escalate, then verify the elevated context.
6. Read the objective flag cleanly and stop.

## Linux privilege escalation

- **Identity and groups:** `id`, `groups`, `sudo -l`, `uname -a`, `/etc/os-release`.
- **Linux capabilities:** `getcap -r / 2>/dev/null`. Treat `cap_setuid` on
  `python`, `perl`, `node`, `tar`, or similar as a direct escalation candidate.
- **SUID/SGID binaries:** `find / -perm -4000 -type f 2>/dev/null` and
  `find / -perm -2000 -type f 2>/dev/null`; check each against GTFOBins.
- **GTFOBins lookups:** match the exact binary and version before running an
  exploit; do not assume a generic payload works.
- **Scheduled work:** review `/etc/crontab`, `/etc/cron.*`, user crontabs, and
  `systemctl list-timers --all` for writable scripts or predictable paths.
- **Writable scripts and PATH hijacking:** find world-writable files/directories
  used by root, and check for relative-path execution or a writable `PATH` entry.
- **Internal listening ports:** `ss -tulpn`; a localhost-only service may expose
  an unauthenticated admin interface or credentials.
- **Credentials:** inspect environment variables, shell history, config files,
  backups, and database files for reusable secrets.
- **Automated enumeration:** run `linpeas.sh` when manual enumeration stalls;
  treat its output as leads, not proof.
- **Kernel and packages:** compare `uname -r` against known local-root exploits;
  only use an exploit that matches the exact kernel and distro.

## Windows privilege escalation

- **Privileges:** `whoami /priv`; `SeImpersonatePrivilege` /
  `SeAssignPrimaryTokenPrivilege` suggest a potato-family escalation.
- **Groups:** `whoami /groups`; look for local admin, backup, or service groups.
- **Services:** enumerate unquoted service paths, weak service permissions, and
  writable service binaries or directories.
- **Registry:** check weak registry permissions on service keys and autoruns.
- **Scheduled tasks:** review task definitions for writable scripts or binaries.
- **Stored credentials:** `cmdkey /list`, registry autologon values, unattended
  install files, and configuration files.
- **Automated enumeration:** run `winpeas` when manual enumeration stalls; verify
  each lead manually before acting.

## Verification

- Confirm the elevated context with `id` (Linux) or `whoami /groups` (Windows).
- Read `root.txt` or the root/Administrator flag cleanly, once.
- Save the exact command, output, and timestamp under `evidence/`.
- Record the vector and the reproduction steps in `notes/`.

## False-positive traps

- A writable file is not escalation unless a privileged process executes it.
- A version banner alone is not a kernel exploit; confirm the exact build.
- `sudo -l` output listing a binary is not proof; confirm the permitted arguments.
- LinPEAS/WinPEAS highlights are leads; reproduce the escalation manually.

## Exit criteria

- Elevated context proven.
- `root.txt` / root flag captured.
- Vector and reproduction steps documented in `notes/`.
