# IDOR / Access Control Checklist

- [ ] Two controlled accounts, ideally different tenants.
- [ ] Object ownership established for account A.
- [ ] Read replay with account B.
- [ ] Update/delete replay with account B.
- [ ] Identifier variants tested (numeric, UUID, slug, nested).
- [ ] Role/tenant fields tested for mass assignment.
- [ ] Method and content-type variants tested.
- [ ] Minimum sensitive record captured.
- [ ] Public/same-tenant false positives excluded.

Never enumerate beyond the minimum proof.
