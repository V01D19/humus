---
id: xxe
name: XML External Entity
description: "XML parser entity resolution, file read and SSRF chains."
aliases: [xxe, xml-external-entity]
triggers: [xxe, xml external entity, xml, svg, doctype]
route: xxe
---

# XML External Entity

## When to use

The application parses XML, SVG, DOCX/XLSX, SAML or SOAP input.

## Checklist

- [ ] Identify the parser and whether external entities are enabled.
- [ ] Start with an internal entity to confirm entity expansion.
- [ ] Use a local file entity with a benign, known file.
- [ ] Test parameter entities and error-based exfiltration if direct output is blind.
- [ ] Try SSRF via an external entity only with a controlled listener.
- [ ] Check SVG, office-document and SAML import paths separately.
- [ ] Stop at the first proof of file read or internal reachability.

## Signals that raise priority

- `/etc/passwd` or application config readable.
- Cloud metadata or internal service reachable.
- SAML assertion parsing accepts attacker-controlled entities.
- Billion-laughs style denial of service is possible (report only if in policy).

## False positives

- Parser rejects `DOCTYPE` and returns a clean validation error.
- Entity is expanded but no external resolution occurs.
- Input is parsed as JSON despite the XML content type.

## Evidence

- Exact XML payload and the response containing the resolved entity.
- Parser/version fingerprint.
- Redacted file content proving read access.

## Reporting

State the parser, the enabled feature, the file or network boundary reached and
the fix (disable DTDs/external entities, harden the parser).
