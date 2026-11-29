# Context Ledger

Append-only session context. Newest entries at the top. Keep every row
pipe-delimited and compact (about 3-5 lines per meaningful action).

## Entry format

```text
timestamp | target | action | result | evidence path | next action
```

| Timestamp | Target | Action | Result | Evidence | Next action |
| --- | --- | --- | --- | --- | --- |
| 2026-01-01T00:00Z | bootstrap | repository scaffolding only | scope locked to the repository; no live target tested | - | run preflight for the first authorized target |
2026-11-29T10:07Z | 10.129.152.8 (cap) | CTF solve | nmap 21/22/80; /download/0 PCAP leaked FTP nathan:Buck3tH4TF0RM3!; SSH reuse; python3.8 cap_setuid -> root | user.txt 698e668b... / root.txt 9c4e5349... | testing/10.129.152.8/_root/notes/writeup.md | done
