---
id: file-upload
name: File Upload
description: "Extension, MIME, polyglot and storage-path upload weaknesses."
aliases: [upload, file-upload, unrestricted-upload]
triggers: [upload, file upload, multipart, content type, extension]
route: upload
---

# File Upload

## When to use

Profile images, documents, imports, avatars, attachments or bulk importers.

## Checklist

- [ ] Test extension allow-lists with case, double extension and null byte variants.
- [ ] Compare declared `Content-Type` with server-side sniffing.
- [ ] Check whether the stored path is predictable or publicly readable.
- [ ] Try SVG/HTML for stored XSS only if the file is served inline.
- [ ] Test archive extraction for path traversal (zip slip) safely.
- [ ] Check image processing for SSRF or metadata leaks.
- [ ] Upload only benign files; never execute a web shell on production.

## Signals that raise priority

- Server-side execution of uploaded content.
- File served from the application origin with an executable MIME type.
- Path traversal writes outside the intended directory.
- Uploaded file readable by other tenants.

## False positives

- Files stored on an isolated CDN with `Content-Disposition: attachment`.
- Extension accepted but content re-encoded or sanitized.
- Upload requires an admin account that already has code execution.

## Evidence

- Original upload request and stored file URL.
- Response headers and content-type from the storage host.
- Proof of execution or cross-tenant read with a harmless marker.

## Reporting

Describe the bypass, storage location, execution context and impact. Recommend
content sniffing, re-encoding, isolated storage and a restrictive CSP.
