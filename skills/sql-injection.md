---
id: sql-injection
name: SQL Injection
description: "Error, boolean, time and out-of-band SQL injection validation."
aliases: [sqli, sql, sql-injection]
triggers: [sql, sqli, sql injection, database, blind, union]
route: sqli
---

# SQL Injection

## When to use

User-controlled input reaches a database query, ORM raw fragment or search
filter. Test the smallest payload that distinguishes interpretation.

## Checklist

- [ ] Establish a stable baseline and identify the parameter's context.
- [ ] Try a single quote and compare status, body length and timing.
- [ ] Use boolean pairs with identical semantics to confirm differential behavior.
- [ ] If blind, use a short time delay and repeat to rule out jitter.
- [ ] Identify the DBMS from error text only if errors are already exposed.
- [ ] Prove data access with a harmless expression (e.g. version), not a dump.
- [ ] Stop after the minimum proof; never modify data.

## Safe payload ladder

1. `'` and `''` differential.
2. `' AND '1'='1` vs `' AND '1'='2`.
3. DBMS-specific time delay with a conservative value.
4. Out-of-band callback only if the program permits external interaction.
5. `UNION SELECT` with matching column count and a single constant.

## Signals that raise priority

- Authentication bypass or cross-tenant data access.
- Writable query path (INSERT/UPDATE) with controllable values.
- Stacked queries or file read/write capability.
- Error messages revealing schema or credentials.

## False positives

- Generic 500 errors caused by malformed input.
- WAF blocks that never reach the query.
- Timing jitter from network or background jobs (repeat and control).
- Cached pages returning stale content.

## Reporting

Include the exact request, the differential pair, DBMS evidence, the data class
reachable and a remediation note (parameterized queries). Redact extracted data.
