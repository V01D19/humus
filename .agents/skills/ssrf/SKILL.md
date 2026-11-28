---
id: ssrf
name: Server-Side Request Forgery
description: "Internal reachability, redirect bypass and cloud metadata impact."
aliases: [ssrf, server-side-request-forgery]
triggers: [ssrf, server side request forgery, callback, metadata, url fetch]
route: ssrf
---

# Server-Side Request Forgery

## When to use

A server fetches a URL, webhook, image, import or preview supplied by the user.

## Checklist

- [ ] Use a collaborator or listener you control and record the callback.
- [ ] Test only the scheme/host needed to prove server-side fetch.
- [ ] Try redirects, DNS rebinding and URL parser confusion.
- [ ] Check loopback, private ranges and cloud metadata endpoints carefully.
- [ ] Determine whether the response is returned, reflected or blind.
- [ ] Stop before reading secrets; a metadata reachability proof is enough.
- [ ] Verify egress restrictions and whether the callback is unique to the target.

## Signals that raise priority

- Cloud metadata credentials reachable.
- Internal admin or service mesh endpoints reachable.
- Response body reflected back to the attacker.
- SSRF chains to a file read or RCE primitive.

## False positives

- Callback caused by the browser, not the server.
- The target only fetches from an allow-listed CDN.
- DNS resolution occurs but no HTTP request is made.
- Shared collaborator hit from an unrelated scan.

## Evidence

- Unique callback token, timestamp and source IP.
- Request that triggered the fetch.
- Proof of which component made the request (server vs client).
- Redacted response if internal data is reachable.

## Reporting

Describe the fetch primitive, the reachable network boundary and the maximum
impact demonstrated. Recommend allow-lists, egress controls and metadata
hardening.
