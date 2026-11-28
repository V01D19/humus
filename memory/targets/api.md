# API / GraphQL Checklist

- [ ] Schema discovered (OpenAPI, introspection, bundles).
- [ ] Authorization compared per role.
- [ ] Object-level authorization tested on id fields.
- [ ] Mass assignment tested on create/update.
- [ ] Pagination/filter/export scope leaks tested.
- [ ] GraphQL aliases, fragments, nested lookups, batching tested.
- [ ] Rate limits scoped correctly.
- [ ] Error handling checked for internal detail.
- [ ] Minimal operation + variables captured.

Prefer one-field proof over bulk extraction.
