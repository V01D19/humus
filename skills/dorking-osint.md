---
id: dorking-osint
name: Dorking and OSINT
description: "Search-engine and public-source discovery without touching the target."
aliases: [dorking, osint, google-dork, dorks]
triggers: [dork, dorking, osint, search engine, github, leak]
route: recon
---

# Dorking and OSINT

Passive discovery only. Do not use search results as proof of exploitability.

## When to use

- Expanding the surface without sending traffic to the target.
- Looking for leaked credentials, documents or source references.

## Checklist

- [ ] Build queries from the root domain, product names and error strings.
- [ ] Search code hosts for keys, internal hostnames and CI configuration.
- [ ] Check public document stores for metadata and redacted material.
- [ ] Verify every hit belongs to the program before acting on it.
- [ ] Never authenticate with found credentials or access private data.
- [ ] Record query, engine, timestamp and a redacted result snippet.

## High-value patterns

- `site:target.com ext:env | ext:bak | ext:sql`
- `"target.com" password | token | api_key`
- `site:github.com "target.com" "BEGIN PRIVATE KEY"`
- `site:trello.com target`
- `inurl:target.com intitle:index.of`

## Triage

A leaked key is only a finding if it is live, in scope and grants access the
program considers sensitive. Rotate-first programs may forbid validation; follow
the policy and report the exposure with a redacted sample.

## False positives

- Example keys, test fixtures, expired tokens.
- Public marketing documents that merely mention the brand.
- Mirrors or third-party sites outside scope.

## Reporting

Include the exact query, a redacted screenshot, why the asset is in scope, and a
safe validation statement (or explicitly say validation was not performed).
