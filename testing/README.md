# Testing Workspace

Each authorized target gets its own tree, created by `scripts/runtime_preflight.py`:

```
testing/<root-domain>/<subdomain>/
├── notes/          # session bootstrap, hypotheses, summary
├── requests/       # raw HTTP requests (redacted)
├── responses/      # raw HTTP responses (redacted)
├── screenshots/    # browser proof
├── scripts/        # per-target helpers
├── scans/          # scanner output + tool versions
├── wordlists/      # target-specific lists
├── urls/           # route inventory
├── subdomains/     # discovery output
├── evidence/       # minimal, redacted proof
└── reports/        # submission-ready reports
```

`_template/` mirrors the layout for reference and is not a target.

Rules:

- Never commit secrets, cookies or customer data.
- Keep raw requests reproducible with the documented account state.
- One directory per hypothesis under `evidence/`.
- Stop at the first sensitive record.
