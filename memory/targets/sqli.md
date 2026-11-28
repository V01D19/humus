# SQL Injection Checklist

- [ ] Parameter context identified (string, numeric, ORDER BY, LIKE).
- [ ] Baseline + control captured.
- [ ] Quote differential tested.
- [ ] Boolean pair with identical semantics tested.
- [ ] Blind timing test repeated at least three times.
- [ ] DBMS identified without dumping data.
- [ ] Minimum data-access proof captured.
- [ ] WAF/error-page false positives excluded.
- [ ] Parameterized-query remediation noted.

Stop at the first sensitive read. Never write or delete data.
