---
description: Render the current attack-surface and finding graph.
agent: build
---

# /mindmap

Target or notes:
$ARGUMENTS

Build a deterministic graph from the current session:

- Root domain -> subdomains -> routes -> parameters.
- Roles and auth boundaries.
- Findings linked to routes and evidence.
- Skill routes used and unexplored branches.

Output a Mermaid graph plus a short text summary:

```mermaid
graph TD
  root[example.com] --> sub[a.example.com]
  sub --> route[/api/v1/users]
  route --> finding[IDOR candidate]
```

Use `learning_engine/graph/builder.py` for the machine-readable graph. Do not
include secrets or personal data in labels.
