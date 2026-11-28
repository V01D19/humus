---
id: api-testing
name: API and GraphQL Testing
description: "REST and GraphQL authorization, schema and input-handling review."
aliases: [api, graphql, rest, openapi]
triggers: [api, graphql, rest, openapi, swagger, mutation, introspection]
route: api
---

# API and GraphQL Testing

## When to use

REST, GraphQL, gRPC-web or mobile backend endpoints are in scope.

## Checklist

- [ ] Discover schemas: OpenAPI, GraphQL introspection, JS bundles, mobile traffic.
- [ ] Compare documented authorization with actual behavior per role.
- [ ] Test object-level authorization on every id-bearing field.
- [ ] Check mass assignment and hidden fields in create/update mutations.
- [ ] Test pagination, filtering and export endpoints for scope leaks.
- [ ] For GraphQL, test aliases, fragments, nested lookups and batching.
- [ ] Verify rate limits and whether they apply per token, IP or tenant.
- [ ] Check error handling for stack traces and internal identifiers.

## High-value signals

- GraphQL node/id lookup bypasses authorization.
- Mutation accepts `role`, `tenantId` or `isAdmin`.
- API version older than the UI exposes weaker checks.
- Bulk export returns other users' records.

## False positives

- Endpoints that require a privileged role by design.
- Schema exposure with no sensitive fields or mutations.
- Rate-limit differences explained by caching.

## Evidence

- Schema excerpt and the exact query/mutation.
- Paired responses for two accounts.
- Field-level proof of unauthorized data or action.

## Reporting

Include the endpoint, auth context, the missing check and the data class. For
GraphQL, include the minimal operation and variables.
