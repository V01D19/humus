# File Upload Checklist

- [ ] Extension allow-list bypass variants tested.
- [ ] Declared content-type vs server sniffing compared.
- [ ] Stored path predictability checked.
- [ ] Public readability and response headers checked.
- [ ] Inline rendering (SVG/HTML) assessed.
- [ ] Archive extraction traversal assessed safely.
- [ ] Image processing SSRF/metadata assessed.
- [ ] Benign marker used; no web shell.
- [ ] Execution or cross-tenant read proven.

Do not upload executable payloads to production.
