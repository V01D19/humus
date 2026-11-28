---
id: support-preview-xss
slug: support-preview-xss
title: Stored XSS in the support ticket preview
source: https://example.org/writeups/support-preview-xss
vuln_class: xss
author: Sample Author
published: 2026-01-04
date: 2026-01-04
entry_point: Support ticket body rendered in the agent HTML preview
precondition: Attacker can submit a ticket; a support agent opens the preview in the application origin.
trust_boundary: Untrusted user content crossing into a privileged agent browser session.
bypass: Use a benign canary that survives sanitization and check the exact preview route for missing CSP.
proof_method: Store the payload, reopen the ticket in a separate agent session, and confirm execution in the victim view with a screenshot and raw HTML.
fp_trap: Execution only in the submitter's own browser, a sanitized DOM, or a CSP block is not a reportable stored XSS.
chain_opportunity: Agent session compromise, then privileged support or admin actions against other tenants.
tags: xss, stored, support, csp
processed: true
raw_file: support-preview-xss.md
---

# Summary

Support agents viewed ticket bodies in an HTML preview. A benign canary
executed in the agent context and survived sanitization.

# Validation

The payload was stored, persisted across sessions and executed in a real
browser. CSP was absent on the preview route.

# Impact

An unauthenticated user could execute script in an agent's session.

Lesson: Prove stored XSS in the victim's actual view, not the submitter's.

Lesson: Check CSP on the exact route that renders the stored content.
