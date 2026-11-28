---
id: cloud-storage-exposure
name: Cloud Storage Exposure
description: "Bucket discovery, permission review and non-destructive exposure proof."
aliases: [s3, bucket, cloud, storage]
triggers: [s3, bucket, cloud storage, azure blob, gcs, public object]
route: cloud
---

# Cloud Storage Exposure

## When to use

The target references buckets, blob containers, CDN origins or signed URLs.

## Checklist

- [ ] Identify provider and bucket name from URLs, JS and DNS.
- [ ] Test list/read permissions with unauthenticated requests.
- [ ] Check write/delete permissions only with a harmless test object if allowed.
- [ ] Review signed-URL expiry, scope and replay behavior.
- [ ] Look for directory listing, backups, source maps and customer exports.
- [ ] Confirm the bucket belongs to the program before reporting.
- [ ] Stop at the first sensitive object; do not download customer data.

## Signals that raise priority

- Public listing of customer data or credentials.
- Writable bucket used by the production application.
- Signed URL can be modified to reach another tenant's object.
- Bucket contains backups, source or CI secrets.

## False positives

- Intentionally public static assets.
- Bucket owned by a third party or outside scope.
- Listing enabled but every object is a public marketing asset.
- S3 error pages that look like listings.

## Evidence

- Bucket URL, HTTP status and a redacted listing snippet.
- Ownership evidence (CNAME, app reference, TLS certificate).
- One redacted object proving sensitivity.

## Reporting

State the provider, bucket, permission, data class and ownership proof. Recommend
block public access, least-privilege policies and object-level authorization.
