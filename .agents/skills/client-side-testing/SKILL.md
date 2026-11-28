---
id: client-side-testing
name: Client-Side Testing
description: "CSRF, CORS, postMessage, clickjacking and browser policy issues."
aliases: [csrf, cors, postmessage, clickjacking, client-side]
triggers: [csrf, cors, postmessage, clickjacking, client side, csp]
route: client
---

# Client-Side Testing

## When to use

Browser policy, cross-origin behavior or state-changing requests are relevant.

## Checklist

- [ ] Check CSRF tokens on every state-changing request, including JSON and multipart.
- [ ] Test `Origin`/`Referer` validation and SameSite cookie behavior.
- [ ] Review CORS: reflected origins, credentials, wildcard and null origin.
- [ ] Inspect `postMessage` handlers for origin checks and dangerous sinks.
- [ ] Test clickjacking protections (`X-Frame-Options`, CSP `frame-ancestors`).
- [ ] Review CSP for bypasses and missing directives.
- [ ] Check `window.name`, `document.domain` and prototype-pollution gadgets.
- [ ] Verify with a real browser, not only curl.

## Signals that raise priority

- CORS with credentials from an attacker origin.
- CSRF on email/password/role changes.
- postMessage leading to DOM XSS or token theft.
- Clickjacking on a sensitive action with no frame protection.

## False positives

- CORS reflects origin but `Allow-Credentials` is false and data is public.
- CSRF token present but not validated (confirm with a real cross-site request).
- Frame protection present on the sensitive route.

## Evidence

- Browser proof (screenshot, console, network trace).
- Exact origin/headers and the victim action.
- Minimal HTML harness stored under `evidence/`.

## Reporting

Explain the browser trust boundary crossed and the user impact. Include the
minimal proof-of-concept and remediation headers.
