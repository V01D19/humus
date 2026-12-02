---
id: cloud-storage-exposure
name: Cloud Storage Exposure
description: "Bucket/container discovery, permission review, non-destructive exposure proof and provider-specific control mapping (S3, GCS, Azure Blob) with ownership verification."
aliases: [s3, bucket, cloud, storage]
triggers: [s3, bucket, cloud storage, azure blob, gcs, public object, public bucket, storage exposure]
route: cloud
---

# Cloud Storage Exposure

<!-- Authority: AGENTS.md > prioritization.md > this skill. Do not weaken scope, evidence or FP gates. -->
<!-- Tool watchdog applies: any bucket enumerator / listing crawler > 5 minutes triggers the check below. -->
<!-- OOB uses only the user-provided Collaborator/Interactsh domain. Never self-trigger. -->
<!-- Stop at first sensitive object; do not download customer data. -->
<!-- Write/delete tests only with a harmless test object and explicit program permission. -->

## When to use

The target references buckets, blob containers, CDN origins, or signed URLs.

Also use when:

- A JS bundle, HTML, or API response contains a bucket hostname
  (`*.s3.amazonaws.com`, `storage.googleapis.com`,
  `*.blob.core.windows.net`).
- A CNAME or DNS record points to a storage host.
- A signed URL is present (S3 presigned, Azure SAS, GCS signed URL).
- A backup, export, or source-map path exists.

## Preconditions

- Scope confirmed by `runtime_preflight.py` with explicit `--scope` patterns.
- The bucket/container name and provider identified (see Phase 0).
- Ownership evidence collected (CNAME, app reference, TLS cert, program docs).
- A harmless test object prepared (only if write tests are permitted).
- Stop condition written: first sensitive object proven, then stop.
- Tool watchdog armed (see below).

## Tool watchdog (mandatory rule)

Any command running **more than 5 minutes** triggers:

1. Is it producing output? Inspect log, stdout,
   `ps -o pid,etime,pcpu,pmem,cmd -p <pid>`, `lsof -p <pid>`.
2. Is it stuck? No new lines in 60s, CPU ~0%, network idle.
3. **Ask the user before killing.** Report: elapsed, last output line, suspected
   cause, exact kill command.
4. On approval: `SIGTERM`, wait 10s, then `SIGKILL`.
5. Record in `notes/session-bootstrap.md`: tool, start UTC, kill UTC, reason,
   evidence path.

Applies to bucket enumerators, listing crawlers, `s3scanner`, `gobuster`-style
fuzzers.

## Phase 0 — Identify provider and bucket

### Provider fingerprints

| Provider | Host patterns |
| --- | --- |
| AWS S3 | `<bucket>.s3.amazonaws.com`, `<bucket>.s3.<region>.amazonaws.com`, `s3.amazonaws.com/<bucket>` |
| GCS | `storage.googleapis.com/<bucket>`, `<bucket>.storage.googleapis.com` |
| Azure Blob | `<account>.blob.core.windows.net/<container>` |

### Discovery sources

- [ ] JS bundles
      (`grep -oE 'https?://[^"'\'' ]+(s3|blob|storage)[^"'\'' ]*'`)
- [ ] HTML (`<img src>`, `<script src>`, `<link href>`)
- [ ] API responses (export URLs, media URLs)
- [ ] DNS: `dig <host> CNAME` → storage host
- [ ] TLS certificate SANs
- [ ] Program docs / public writeups mentioning the bucket

### Ownership evidence (required before reporting)

- [ ] CNAME chain from a program-controlled host to the bucket.
- [ ] Bucket name referenced in program JS/HTML/API.
- [ ] TLS certificate issued to the program org.
- [ ] Program docs explicitly mention the bucket.
- [ ] Without ownership evidence → **not a finding** (third-party bucket).

## Phase 1 — Test permissions (non-destructive)

### Read / list

```bash
# S3 — list
curl -s "https://<bucket>.s3.amazonaws.com/" | head
# S3 — read known object
curl -sI "https://<bucket>.s3.amazonaws.com/<object>"
# GCS — list
curl -s "https://storage.googleapis.com/storage/v1/b/<bucket>/o"
# Azure Blob — list (if anonymous access allowed)
curl -s "https://<account>.blob.core.windows.net/<container>?restype=container&comp=list"
```

- [ ] `ListBucketResult` (S3) / `items` (GCS) / `<EnumerationResults>`
      (Azure) → listing enabled.
- [ ] `AccessDenied` / 403 → listing blocked (read may still work on known
      objects).
- [ ] `NoSuchBucket` / 404 → bucket does not exist or name wrong.

### Write / delete (only if permitted)

- [ ] Prepare a harmless test object (`poc-<rand>.txt` with a marker).
- [ ] Only if the program explicitly allows write tests.
- [ ] PUT the object, verify, then DELETE it.
- [ ] Record the exact object name and timestamps for cleanup.
- [ ] Never write to a production path, never overwrite an existing object.

## Phase 2 — Signed URL review

### S3 presigned

- [ ] Which headers are in `X-Amz-SignedHeaders`? (host only → content-type can
      be changed)
- [ ] Is the full key signed or only a prefix? (prefix → path traversal to
      another object)
- [ ] Expiry (`X-Amz-Expires`) reasonable?
- [ ] Can the URL be replayed after expiry? (should be rejected)

### Azure SAS

- [ ] `sr=` (signed resource) — container vs service vs account.
- [ ] `sp=` (signed permissions) — includes write/list?
- [ ] `se=` (expiry) reasonable?
- [ ] User-delegated SAS (recommended) vs account-key SAS (weaker).

### GCS signed URL

- [ ] `X-Goog-SignedHeaders` includes `content-type`?
- [ ] Expiry reasonable?
- [ ] Resumable upload scope broader than intended?

## Phase 3 — Content review (non-destructive)

- [ ] Directory listing enabled?
- [ ] Backups (`.bak`, `.sql`, `.zip`, `.tar.gz`)?
- [ ] Source maps (`.map`)?
- [ ] Customer exports (`.csv`, `.json`, `.xlsx`)?
- [ ] Config files (`.env`, `config.json`, `credentials`)?
- [ ] CI secrets / tokens / keys?
- [ ] Stop at the first sensitive object; do not download customer data.
- [ ] Redact the listing snippet (first object name + first 6 chars of any
      value).

## Phase 4 — Provider control matrix (what a finding maps to)

Use this matrix in the report to name the exact missing control.

### AWS S3

| Control | What to check | Finding if missing |
| --- | --- | --- |
| Block Public Access (account-level) | `aws s3control get-public-access-block` | Account exposes every bucket |
| Block Public Access (bucket-level) | `GetBucketPolicyStatus` | Bucket-level override of account setting |
| Object Ownership (ACLs disabled) | `GetBucketOwnershipControls` | ACL-based public grants persist |
| Bucket policy `Principal: "*"` | `GetBucketPolicy` | Wildcard principal |
| Bucket policy `Action: "*"` | `GetBucketPolicy` | Wildcard action |
| `s3:ListBucket` / `s3:GetObject` for AllUsers | `GetBucketAcl` | Public read/list |
| `aws:SecureTransport` condition | `GetBucketPolicy` | HTTP access allowed |
| Default encryption (SSE-S3 / KMS) | `GetBucketEncryption` | Unencrypted at rest |
| CloudTrail data events for S3 | CloudTrail config | No audit trail |
| IAM Access Analyzer for S3 | Access Analyzer findings | Unreviewed public access |
| AWS Config rules `s3-bucket-public-read-prohibited` / `s3-bucket-public-write-prohibited` | Config | Detective control missing |

### GCS

| Control | What to check | Finding if missing |
| --- | --- | --- |
| Public Access Prevention (enforced) | `gcloud storage buckets describe` | Public access allowed |
| Uniform bucket-level access | Same | ACL-based grants persist |
| IAM `allUsers` / `allAuthenticatedUsers` | `gcloud storage buckets get-iam-policy` | Public read |
| Object versioning | Bucket config | No rollback after overwrite |
| Data access audit logs | Cloud Audit Logs | No audit trail |
| VPC Service Controls | Perimeter config | Exfiltration path open |

### Azure Blob

| Control | What to check | Finding if missing |
| --- | --- | --- |
| Anonymous access disabled | `AllowBlobPublicAccess` on storage account | Public read |
| Shared Key authorization disabled | `allowSharedKeyAccess: false` | Account-key compromise risk |
| Minimum TLS 1.2 | Storage account config | Downgrade risk |
| Private endpoints / firewall | Network rules | Public endpoint exposed |
| RBAC least privilege | Role assignments | Over-broad access |
| User-delegated SAS (not account SAS) | SAS config | Long-lived credential |
| Resource lock (`CanNotDelete`) | Resource config | Accidental/malicious deletion |

## Phase 5 — Ownership verification (before reporting)

- [ ] Bucket is referenced by a program-controlled host (CNAME, JS, HTML, API).
- [ ] Bucket name matches program naming or docs.
- [ ] TLS cert SAN matches program org.
- [ ] Program scope explicitly includes the bucket host.
- [ ] If any of the above is missing → out of scope or third-party → do not
      report.

## High-value signals

- Public listing of customer data or credentials.
- Writable bucket used by the production application.
- Signed URL can be modified to reach another tenant's object.
- Bucket contains backups, source, or CI secrets.
- Account-level Block Public Access disabled (AWS) exposing every bucket.
- GCS `allUsers` binding present.
- Azure `AllowBlobPublicAccess: true`.
- Wildcard `Principal: "*"` in S3 bucket policy.

## Evidence

- Bucket URL, HTTP status, and a redacted listing snippet.
- Ownership evidence (CNAME, app reference, TLS certificate).
- One redacted object proving sensitivity (first 6 chars only).
- Provider control matrix row(s) that are missing.
- For signed URLs: the exact URL (redacted), the bypass attempt, and the result.
- For write tests: exact object name, timestamps, cleanup confirmation.
- One-sentence impact statement and stop point.
- Redact cookies, tokens, PII, customer data; keep raw locally.

## False positives

- Intentionally public static assets (marketing, fonts, public docs).
- Bucket owned by a third party or outside scope.
- Listing enabled but every object is a public marketing asset.
- S3 error pages that look like listings (`AccessDenied` XML is not a listing).
- Public read on a bucket with only public assets and no secrets.
- Signed URL expired and rejected (not a finding).
- Bucket name guessed but does not exist (`NoSuchBucket`).
- `allUsers` binding present but IAM condition restricts access (verify).

## Learning engine hooks (optional, recommended)

`during_testing` signals: `bucket_listing_enabled`, `bucket_public_read`,
`bucket_public_write`, `bucket_acl_public`, `bucket_policy_wildcard`,
`account_block_public_access_disabled`, `gcs_allusers_binding`,
`azure_allow_blob_public`, `signed_url_scope_broad`,
`signed_url_header_not_signed`, `ownership_confirmed`.

`after_finding` severity calibrated by `prioritization.md`; non-confirmed capped
at P2.

## Promotion & FP gate

- Never promote past OBSERVATION without reproducing twice from a clean session.
- Apply the ten-question FP gate in `prioritization.md` §17.3 before any report.
- Stop at the first sensitive object; do not download customer data.
- No write/delete tests without explicit program permission and a harmless test
  object.
- No high-volume bucket enumeration; bounded and logged.
- Ownership evidence is mandatory before reporting.

## Reporting

State the provider, bucket/container, permission (list/read/write), data class,
and ownership proof. Map the finding to the exact missing control from the
provider matrix (e.g., "AWS S3 Block Public Access disabled at account level" or
"GCS Public Access Prevention not enforced").

Recommend: block public access at account level, disable ACLs / enforce uniform
bucket-level access, remove `Principal: "*"` and `allUsers` bindings, enforce
`aws:SecureTransport` / TLS 1.2, enable default encryption, enable CloudTrail /
data access audit logs, and use signed URLs with the minimum scope and lifetime.
