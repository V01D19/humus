---
name: recon-tech-stack
description: Fingerprint a target's backend framework and frontend stack from response headers and JS bundle paths, then map the detected stack to its highest-probability bug classes. Use after recon-live-hosts, or whenever asked to identify a site's tech stack or what framework a target runs. Saves time by pointing manual testing at the bug classes most likely for that stack first.
---

# Tech Stack Detection

A 2-minute check that reorders the rest of the hunt: knowing the stack tells you which bug class is worth testing first, instead of trying everything generically.

## Run

```bash
TARGET="target.com"

# Response headers reveal the backend
curl -sI "https://$TARGET" | grep -iE "server|x-powered-by|x-aspnet|x-runtime|x-generator"
```

Signal reference:

| Header / path signal | Stack |
|---|---|
| `Server: nginx` + `X-Powered-By: PHP/7.4` | PHP |
| `Server: gunicorn` or `X-Powered-By: Express` | Python / Node.js |
| `X-Powered-By: ASP.NET` | .NET |
| `Server: Apache Tomcat` | Java |
| `X-Runtime: Ruby` | Ruby on Rails |
| `/_next/static/` in JS paths | Next.js |
| `/static/js/main.chunk.js` | Create React App |
| `/packs/` | Rails + Webpacker |
| `/__nuxt/` | Nuxt.js (Vue) |

## Stack → Primary Bug Class Map

| Stack | Hunt First | Hunt Second |
|---|---|---|
| Ruby on Rails | Mass assignment | IDOR (`:id` routes) |
| Django | IDOR (ModelViewSet, no object perms) | SSTI (`mark_safe`) |
| Flask | SSTI (`render_template_string`) | SSRF (`requests` lib) |
| Laravel | Mass assignment (`$fillable`) | IDOR (Eloquent, no ownership check) |
| Express (Node.js) | Prototype pollution | Path traversal / debug surface (`/_debug`, `/__debug__`) |
| Spring Boot | Actuator endpoints (full surface via exposed `/actuator/*`) | SSTI (Thymeleaf) |
| ASP.NET | ViewState deserialization (if encrypted, also test padding-oracle) | Open redirect (`ReturnUrl`) |
| Next.js | SSRF via Server Actions + `/_next/data/` | Open redirect via `redirect()` |
| GraphQL | Introspection → auth bypass on mutations | IDOR via `node(id:)` |
| WordPress | Plugin SQLi | REST API auth bypass |
| SPA (React/Vue/Svelte/Angular) | DOM XSS sinks via state/router, `postMessage` cross-frame entry points | Client-side-only role checks (route auth bypass) |

## Output

A one-line stack identification plus the two bug classes to prioritize. Feed this into whichever vuln-testing skill covers that stack's bug classes (e.g. web2-vuln-classes, if available) — this skill only identifies the target, it doesn't test it.

## Notes

- Headers can be deliberately stripped or spoofed — treat this as a strong hint, not certainty, and confirm with a second signal (JS bundle paths, error page fingerprints, cookie names) before fully committing testing time to one stack's bug classes.
- A mismatch between header stack and JS-path stack (e.g. `X-Powered-By: PHP` but `/_next/` in paths) usually means a reverse proxy or BFF in front of a different backend — worth noting as a hint toward an SSRF pivot point.
