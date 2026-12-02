---
id: clickjacking
name: Clickjacking
description: "Framing of sensitive actions without adequate frame protection: XFO/CSP detection, sandbox and frame-busting bypass, multi-step and drag-and-drop UI redress, high-impact targets."
aliases: [clickjacking, click-jacking, ui-redress]
triggers: [clickjacking, click jacking, ui redress, x frame options, frame ancestors, iframe overlay]
route: client
---

# Clickjacking

<!-- Authority: AGENTS.md > prioritization.md > this skill. Do not weaken scope, evidence or FP gates. -->
<!-- Tool watchdog applies: any framing harness / browser automation > 5 minutes triggers the check below. -->
<!-- OOB uses only the user-provided Collaborator/Interactsh domain. Never self-trigger. -->
<!-- Stop at first proof: the framed state-change actually completes on your controlled account. -->
<!-- No destructive proofs: no real delete, no real transfer, no real role change on production. -->

## When to use

A sensitive action or authenticated page can be embedded in an
attacker-controlled frame.

Also use when:

- `X-Frame-Options` / CSP `frame-ancestors` absent or weak on a sensitive route.
- Frame-busting is client-side JS only (bypassable).
- A multi-step confirmation flow (delete, transfer) can be aligned.
- An OAuth "Allow" screen or MFA-disable page is frameable.

Out of scope (load the listed skill):

- CSRF on state-changing actions → `csrf`
- XSS in the framed page → `reflected-xss`

## Preconditions

- Scope confirmed by `runtime_preflight.py` with explicit `--scope` patterns.
- Two accounts you control (A and B), ideally in different tenants.
- Baseline response headers for every sensitive route (raw, timestamped).
- A local attacker page under your control.
- Stop condition written: first proof of framed state change on your controlled
  account, then stop.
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

Applies to framing harnesses, browser automation, multi-click scripts.

## Phase 0 — Detect frame protection

### `X-Frame-Options`

| Value | Meaning |
| --- | --- |
| `DENY` | Cannot be framed (secure) |
| `SAMEORIGIN` | Same-origin framing only (secure cross-origin) |
| `ALLOW-FROM uri` | Deprecated; browser support inconsistent (often ignored by Chrome/Safari) |
| absent | Frameable (likely vulnerable) |

### CSP `frame-ancestors`

| Value | Meaning |
| --- | --- |
| `'none'` | Cannot be framed |
| `'self'` | Same-origin only |
| `https://a.com` | Specific origin |
| absent | Frameable |

CSP `frame-ancestors` **supersedes** `X-Frame-Options` in modern browsers.

### Quick PoC test

```html
<iframe src="https://target.com/sensitive-action" width="800" height="600"></iframe>
```

If it loads → frameable → potentially vulnerable.

### Frame-busting JS detection

```js
if (top.location.hostname !== self.location.hostname) {
  top.location.href = self.location.href;
}
```

If present but no CSP `frame-ancestors` → often bypassable (Phase 2).

## Phase 1 — Sensitive route inventory

- [ ] Account deletion
- [ ] Email/password change
- [ ] Admin panel actions (add user, change role)
- [ ] Payment confirmation
- [ ] OAuth authorization ("Allow" button)
- [ ] 2FA disable
- [ ] API key generation
- [ ] Webhook configuration
- [ ] Permission grant / role assignment

For each: method, method path, auth, XFO, `frame-ancestors`, whether it requires
a confirmation step.

## Phase 2 — Bypass techniques

### Frame-busting script bypass (sandbox)

```html
<iframe src="https://target.com" sandbox="allow-forms allow-scripts"></iframe>
<!-- sandbox without allow-top-navigation prevents frame-busting -->
```

- [ ] Confirm the sandbox blocks `top.location` changes.
- [ ] Confirm the framed form still submits.

### `X-Frame-Options: ALLOW-FROM` bypass

- [ ] `ALLOW-FROM` is ignored by Chrome/Safari.
- [ ] If the server relies solely on `ALLOW-FROM` → frameable in modern browsers.

### Double framing

- [ ] `XFO: SAMEORIGIN` on target, but a same-origin page (without XFO) can frame
      it.
- [ ] Use the intermediary page as the frame parent.

### `about:blank` / wrapper bypass

- [ ] Wrap the target in an `about:blank` iframe, then draw over it.
- [ ] Check if `SAMEORIGIN` is satisfied by the wrapper's origin.

### Mobile / legacy routes

- [ ] Mobile subdomain, legacy `/v1/` UI, or a print/export route may lack XFO.

## Phase 3 — Proof-of-concept templates

### Basic single-click

```html
<html><head><title>Free Prize</title></head><body>
<h1>Click the button to claim your prize!</h1>
<style>
  iframe { position: absolute; top: 300px; left: 60px;
           width: 500px; height: 200px; opacity: 0.0001; z-index: 2; }
</style>
<iframe src="https://target.com/account/settings?action=delete"></iframe>
</body></html>
```

### Multi-step (confirmation)

```html
<div id="step1">
  <button onclick="document.getElementById('step1').style.display='none';
                    document.getElementById('step2').style.display='block';">
    Step 1: Click here
  </button>
</div>
<div id="step2" style="display:none">
  <button>Step 2: Confirm</button>
</div>
<iframe src="https://target.com/admin/action"
  style="position:absolute; top:0; left:0; width:100%; height:100%;
         opacity:0.0001; z-index:2;"></iframe>
```

Reposition the iframe for each step so the transparent button aligns with the
decoy.

### Drag-and-drop UI redress

- [ ] Extract data from one iframe into another using HTML5 drag events.
- [ ] Victim drags across invisible iframes, transferring tokens or data.
- [ ] Only on your controlled account; no real data exfil.

### State-change verification

- [ ] Use account A (victim-side) and account B (observer).
- [ ] Complete the framed action on A.
- [ ] Verify the state change from B (server-side).
- [ ] If the change landed → clickjacking confirmed.

## Phase 4 — High-impact targets

| Target | Why it matters |
| --- | --- |
| Account deletion | Destructive; ATO-adjacent |
| Email/password change | Direct ATO |
| Admin panel actions | Privilege escalation |
| Payment confirmation | Financial |
| OAuth "Allow" | Grants attacker a token |
| 2FA disable | Removes second factor |
| API key generation | Long-lived access |
| Webhook configuration | SSRF / exfil pivot |

## High-value signals

- A sensitive action completes with no frame protection.
- Frame-busting is client-side JS only and bypassable (sandbox).
- `ALLOW-FROM` relied on (ignored by modern browsers).
- Double-framing bypasses `SAMEORIGIN`.
- Mobile/legacy route lacks XFO/CSP.
- Multi-step confirmation clickjacked end-to-end.

## Evidence

- Framing harness HTML under `evidence/` plus a screenshot.
- Before/after state with the victim account (A), verified from B.
- Exact response headers for the framed route.
- For multi-step: the click sequence and the final state change.
- One-sentence impact statement and stop point.
- Redact cookies, tokens, PII; keep raw locally.

## False positives

- `X-Frame-Options: DENY` or CSP `frame-ancestors` blocks framing.
- The action requires interaction the overlay cannot capture (e.g., typing).
- The page frames but the sensitive action is not reachable in the frame.
- Browser refuses the frame regardless of response headers.
- Frame-busting JS is effective (uses CSP or a non-bypassable method).
- State change requires a value the attacker cannot predict (MFA code, CSRF
  token bound to session).
- The "sensitive action" is actually a safe idempotent read.

## Learning engine hooks (optional, recommended)

`during_testing` signals: `frameable_sensitive_route`, `xfo_missing`,
`frame_ancestors_missing`, `framebuster_bypassable`, `sandbox_bypass`,
`allow_from_ignored`, `double_frame_bypass`, `multi_step_clickjack`,
`drag_drop_clickjack`, `state_change_confirmed`.

`after_finding` severity calibrated by `prioritization.md`; non-confirmed capped
at P2.

## Promotion & FP gate

- Never promote past OBSERVATION without reproducing twice from a clean session.
- Apply the ten-question FP gate in `prioritization.md` §17.3 before any report.
- Stop at the first proof of framed state change on your controlled account.
- No destructive proofs: no real delete, no real transfer, no real role change on
  production.
- PoC uses your own accounts and a local attacker page.
- Drag-and-drop tests on your own data only.

## Reporting

Show the framed sensitive action and the state change it produces. Include the
raw response headers, the framing harness HTML, and the before/after state.
Recommend `frame-ancestors` (or `X-Frame-Options: DENY`) on all authenticated
routes and re-validation of sensitive actions server-side (not just UI gating).
