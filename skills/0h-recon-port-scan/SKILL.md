---
name: recon-port-scan
description: Scan live hosts for open non-standard ports (alt HTTP ports, Redis, internal APIs) using naabu, writing results to recon/$TARGET/open-ports.txt. Use after recon-live-hosts, or whenever asked to port scan a target or find services running on non-standard ports. Frequently skipped in recon but a common source of easy wins (admin panels, debug services on alt ports).
---

# Port Scanning

Finds services that don't show up in a pure web-host scan: admin panels on alt ports, debug endpoints, exposed internal services (Redis, Elasticsearch, databases). This is the step most hunters skip — don't skip it.

## Prerequisites

```bash
which naabu || echo "[!] install naabu (ProjectDiscovery) first"
```

Input: `recon/$TARGET/live-hosts.txt` (from **recon-live-hosts**).

## Run

```bash
TARGET="target.com"
RECON_DIR="recon/$TARGET"
IN="$RECON_DIR/live-hosts.txt"
OUT="$RECON_DIR/open-ports.txt"

awk '{print $1}' "$IN" \
  | naabu -port 80,443,8080,8443,3000,4000,5000,8000,8888,9000,9090,9200,6379 -silent \
  | tee "$OUT"

echo "[+] Open alt ports found: $(wc -l < "$OUT")"
```

## Output

`recon/$TARGET/open-ports.txt` — one `host:port` per line.

## Notes

- High-value hits to look for specifically: `:8080/actuator/env` (Spring Boot Actuator), `:9200/_cat/indices` (unauthenticated Elasticsearch), `:6379` (Redis with no auth), `:3000`/`:5000`/`:8000` (dev servers left running in prod).
- An open port is the lead, not the finding — confirm the service is actually reachable and unauthenticated before reporting, and check the program's scope covers non-standard ports (some explicitly exclude infrastructure scanning).
- This port list is a starting set, not exhaustive — if the target's stack is known (see **recon-tech-stack**), add stack-specific ports (e.g. 5432/Postgres, 27017/MongoDB, 2375/Docker API) to the `-port` list.
