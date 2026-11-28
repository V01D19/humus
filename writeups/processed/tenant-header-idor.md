---
id: tenant-header-idor
slug: tenant-header-idor
title: Cross-tenant invoice access via trusted tenant header
source: https://example.org/writeups/tenant-header-idor
vuln_class: idor
author: Sample Author
published: 2026-01-02
date: 2026-01-02
entry_point: /api/v1/invoices with client-supplied X-Tenant-Id header
precondition: Authenticated account in tenant A; tenant B owns invoices and both tenants are controlled by the tester.
trust_boundary: Tenant isolation; the server trusts a client-controlled tenant identifier.
bypass: Replace X-Tenant-Id with the victim tenant id while keeping the session token from tenant A.
proof_method: Baseline request with tenant A header vs modified request with tenant B header; read one invoice field to prove the boundary.
fp_trap: Same-tenant object ids, cached responses, or a server that ignores the header can look like IDOR without crossing a tenant.
chain_opportunity: Enumerate tenant ids, then pivot to export, download, and report endpoints for mass cross-tenant data access.
tags: idor, tenant, api, authorization
processed: true
raw_file: tenant-header-idor.md
---

# Summary

The billing API trusted a client-supplied `X-Tenant-Id` header. Replacing it
with another tenant's id returned that tenant's invoices.

# Discovery

The route `/api/v1/invoices` accepted the header and the response contained
objects owned by a different organization.

# Validation

Two controlled accounts in separate tenants were used. Only one invoice field
was read to prove the boundary.

Lesson: Test every tenant/owner field the client controls, not just object ids.

Lesson: Confirm cross-tenant impact with two accounts before reporting IDOR.
