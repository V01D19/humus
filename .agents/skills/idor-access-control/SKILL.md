---
id: idor-access-control
name: IDOR and Access Control
description: "Horizontal and vertical authorization failures across objects and roles."
aliases: [idor, bola, access-control, authorization]
triggers: [idor, bola, access control, authorization, object reference, tenant]
route: idor
---

# IDOR and Access Control

## When to use

Any request that carries an object identifier, tenant id, role or owner field.

## Preconditions

- Two accounts you control, ideally in different tenants.
- A known object owned by account A and its exact identifier.

## Checklist

- [ ] Capture account A's request, then replay with account B's session.
- [ ] Swap numeric ids, UUIDs, slugs, tenant headers and nested object ids.
- [ ] Test read, update, delete and export paths separately.
- [ ] Try HTTP method changes and alternate content types.
- [ ] Check whether the UI hides a field the API still accepts.
- [ ] Verify impact on data you do not own; stop at the first sensitive record.
- [ ] Record the minimum proof (one field, one record) and redact the rest.

## High-value signals

- Account B receives account A's private data.
- Role/tenant fields accepted from the client.
- GraphQL node lookup ignores authorization.
- Bulk endpoints leak more than the single-object endpoint.

## Evidence

- Paired requests with both sessions and redacted responses.
- Ownership proof for both accounts.
- Clear statement of what data or action crossed the boundary.

## False positives

- Public objects by design.
- Shared organization data where both accounts belong to the same tenant.
- Cached responses that do not reflect another user's data.

## Reporting

Describe the object, the missing check, the affected users and the data class.
Do not enumerate beyond the minimum needed to prove impact.
