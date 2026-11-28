---
id: web-app-mapping
name: Web Application Mapping
description: "Map routes, parameters, roles and state transitions before testing."
aliases: [mapping, crawl, content-discovery, surface]
triggers: [crawl, mapping, content discovery, endpoint, parameter, route]
route: recon
---

# Web Application Mapping

## When to use

Before any injection, access-control or logic testing.

## Checklist

- [ ] Crawl as each available role, including unauthenticated.
- [ ] Record every route, method, parameter, content type and auth requirement.
- [ ] Identify state-changing requests and their CSRF defenses.
- [ ] Note object identifiers and where they are trusted.
- [ ] Map file upload, import/export, webhook and URL-fetch features.
- [ ] Capture OpenAPI/GraphQL schema endpoints if exposed.
- [ ] Save a route inventory under `urls/` and a human summary in `notes/`.

## Prioritization hints

P1: admin, billing, tenant isolation, password reset, OAuth callbacks.
P2: user data export, messaging, integrations, role changes.
P3: profile fields, search, low-sensitivity settings.
P4: static content and public metadata.

## Evidence

- Baseline request/response for each interesting route.
- Role matrix showing which accounts can reach which routes.
- Parameter table with type, source and sink hypothesis.

## False positives

- Routes that return the same SPA shell for every path.
- Client-side-only route guards with no server data.
- Parameters ignored by the backend (confirm with differential responses).

## Reporting

Mapping is not a finding. Use it to route specialist playbooks and to prove
authorization boundaries later.
