# Context Ledger

Append-only session context. Newest entries at the top. Keep every row
pipe-delimited and compact (about 3-5 lines per meaningful action).

## Entry format

```text
timestamp | target | action | result | evidence path | next action
```

| Timestamp | Target | Action | Result | Evidence | Next action |
| --- | --- | --- | --- | --- | --- |
| 2026-11-30T08:52Z | account.cake.com | manual recon: baseline, API probes, JS bundle analysis (190 files) | API base /api confirmed (401 code 40107); auth=OTP; org/apikey/payment endpoints mapped | testing/cake.com/account.cake.com/evidence/js/ + responses/ | next: await 2 accounts (OTP inbox or session export) + Collaborator |
| 2026-11-30T08:34Z | account.cake.com | boot: policy intake + preflight + recall + skill load | scope locked to exact host (cake.com apex/*.cake.com OOS); P1; skills auth/api/idor/FP/reporting/recon | testing/cake.com/account.cake.com/notes/ | next: baseline GET, then await 2 accounts + Collaborator |
| 2026-01-01T00:00Z | bootstrap | repository scaffolding only | scope locked to the repository; no live target tested | - | run preflight for the first authorized target |
2026-11-29T10:07Z | 10.129.152.8 (cap) | CTF solve | nmap 21/22/80; /download/0 PCAP leaked FTP nathan:Buck3tH4TF0RM3!; SSH reuse; python3.8 cap_setuid -> root | user.txt 698e668b... / root.txt 9c4e5349... | testing/10.129.152.8/_root/notes/writeup.md | done
| 2026-11-30T16:42Z | 10.129.153.8 (cap) | CTF solve | nmap 21/22/80; authless /download/{0,1,2} PCAP IDOR leaked nathan:Buck3tH4TF0RM3!; cred reuse FTP+SSH; python3.8 cap_setuid -> root | user.txt 3e8bc889... / root.txt a814baca... | testing/10.129.153.8/_root/notes/writeup.md | done |
| 2026-11-30T16:50Z | 10.129.153.8 (cap) | CTF solve (reproduced) | nmap 21/22/80; unauth /download/0 + /download/2 PCAP IDOR; tshark -> nathan:Buck3tH4TF0RM3!; FTP+SSH reuse; getcap python3.8 cap_setuid -> root | user.txt 3e8bc889... / root.txt a814baca... | testing/10.129.153.8/_root/notes/writeup.md | done |
