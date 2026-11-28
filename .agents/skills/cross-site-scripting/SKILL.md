---
id: cross-site-scripting
name: Cross-Site Scripting
description: "Reflected, stored and DOM XSS with execution-context proof."
aliases: [xss, cross-site-scripting, dom-xss]
triggers: [xss, cross site scripting, script injection, dom, reflected, stored]
route: xss
---

# Cross-Site Scripting

## When to use

User-controlled data is reflected, stored or written to a DOM sink.

## Checklist

- [ ] Identify the exact output context: HTML, attribute, URL, JS string, CSS.
- [ ] Use a context-appropriate canary, not a generic `<script>`.
- [ ] Confirm execution in a real browser with a benign payload.
- [ ] For stored XSS, prove persistence and the victim view that executes it.
- [ ] For DOM XSS, trace `source -> sink` and show the tainted value.
- [ ] Check CSP and whether it actually blocks the demonstrated payload.
- [ ] Test both authenticated and unauthenticated victim paths.
- [ ] Capture console output, DOM snapshot and a screenshot.

## Signals that raise priority

- Execution in an admin or support view (stored XSS).
- Session theft or CSRF-token exfiltration is plausible.
- Payload survives sanitization and executes without user interaction.
- CSP absent or bypassable on the affected route.

## False positives

- Self-XSS requiring the victim to paste a payload.
- Payload reflected but HTML-encoded in the actual sink.
- CSP blocks execution and no bypass exists.
- Browser mitigations (HttpOnly, Trusted Types) neutralize impact.

## Evidence

- Exact input, exact output location, browser and timestamp.
- Screenshot plus DOM/console proof.
- Minimal payload that demonstrates execution without harming users.

## Reporting

State the context, the missing encoding, the victim action required and the
impact. Recommend output encoding plus a strict CSP.
