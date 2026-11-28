---
id: image-importer-ssrf
slug: image-importer-ssrf
title: SSRF to cloud metadata through the image importer
source: https://example.org/writeups/image-importer-ssrf
vuln_class: ssrf
author: Sample Author
published: 2026-01-03
date: 2026-01-03
entry_point: Image importer URL field that the backend fetches
precondition: Authenticated user can submit an image URL; the server performs the fetch.
trust_boundary: Backend network boundary between the application and internal or cloud metadata services.
bypass: Use a redirect chain, alternate IP encodings, or a URL parser differential to reach the metadata endpoint.
proof_method: Unique callback token plus source IP and user-agent attribution; stop at metadata reachability without reading credentials.
fp_trap: A callback from the tester's browser, CDN cache, or image proxy is not server-side SSRF.
chain_opportunity: Reach cloud metadata, obtain temporary credentials, then access storage or control-plane APIs.
tags: ssrf, cloud, metadata, redirect
processed: true
raw_file: image-importer-ssrf.md
---

# Summary

The image importer fetched arbitrary URLs server-side. A controlled listener
received the request, and a redirect reached the cloud metadata endpoint.

# Validation

A unique callback token confirmed the server, not the browser, made the request.
The metadata endpoint was reachable but credentials were not exfiltrated.

# Impact

An attacker could reach internal services and cloud metadata from the importer.

Lesson: Correlate the callback source IP and user-agent before claiming SSRF.

Lesson: Stop at metadata reachability; do not read credentials.
