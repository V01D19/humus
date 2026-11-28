---
id: subdomain-enumeration
name: Subdomain Enumeration
description: "Passive and active subdomain discovery with scope-safe validation."
aliases: [subdomains, subdomain, enum, enumeration]
triggers: [subdomain, subdomains, enumeration, dns, certificate transparency]
route: recon
---

# Subdomain Enumeration

## When to use

The scope allows discovery of additional hostnames under a root domain.

## Preconditions

- Confirm wildcard scope rules and excluded hosts.
- Prefer passive sources first; active resolution must stay inside scope.

## Checklist

- [ ] Collect certificate-transparency and passive-DNS names.
- [ ] Resolve names and record CNAME/A/AAAA chains.
- [ ] Flag dangling CNAMEs for takeover review (do not claim without proof).
- [ ] Probe HTTP/HTTPS titles, status codes and TLS certificate names.
- [ ] Compare discovered hosts with the program's declared scope.
- [ ] Store raw output under `subdomains/` and a deduplicated list under `urls/`.

## Signals that raise priority

- A host serving a different application or admin panel.
- Dangling cloud CNAME or unclaimed bucket reference.
- Staging/debug host with weaker authentication.
- Certificate names that reveal internal-only services.

## Evidence

- Command, timestamp, source and full output.
- Screenshot of the landing page and response headers.
- Scope citation for every host that will be tested further.

## False positives

- Wildcard DNS answering for random labels.
- CDN edge names that resolve to the same application.
- Historical names that no longer resolve.

## Reporting

Only report a discovered host if it creates a concrete security impact; scope
alone is not a vulnerability.
