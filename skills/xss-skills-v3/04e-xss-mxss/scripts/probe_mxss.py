#!/usr/bin/env python3
"""Playwright prober for sanitizer mXSS canaries and Trusted Types checks.

Runs only in the operator's own browser session against an in-scope target
page that loads the target's sanitizer. For each canary it calls the page's
own DOMPurify.sanitize(), assigns the sanitized output to innerHTML in the
operator's own DOM, and records both the sanitized output and the post-render
mutation. Execution is canary-only: a unique run token that changes
document.title (or a console marker). Nothing is exfiltrated, nothing is
fetched to an external collector, and nothing is submitted to the server
beyond loading the page.

Modes:
  --fingerprint-only   record live sanitizer version, CSP, Trusted Types state
  (default)            run canary groups from --payload-file
  --trusted-types      probe Trusted Types enforcement + defaultPolicy
                       pass-through (string comparison only; results are
                       never assigned to a sink)
  --round-trip         additionally run the innerHTML round-trip
                       renormalization test for the authorized groups
                       (sanitize -> innerHTML -> re-serialize -> re-insert)
  --check-config-weakening
                       additionally test whether the pinned sanitizer reads
                       its config (ALLOWED_ATTR) from Object.prototype, in
                       the operator's own session only; no __proto__ payload
                       is sent to the server

Safety:
  * --scope-file is required; the base host must appear in it, and
    localhost / RFC-1918 / link-local / metadata hosts are refused unless
    explicitly listed there
  * --max-requests defaults to 80; hard cap is 300; above 120 requires
    --confirm-authorized
  * --rate defaults to 2.0 per second; --rate 0 (or negative) is rejected
  * stops on the first 429 / CAPTCHA / lockout signal (exit 3)
  * stops at the first canary execution per surface
  * results are written at mode 0600; only counts are printed to stdout

Exit codes: 0 at least one canary fired, 1 none fired, 2 usage/gate refusal,
3 blocked (429/CAPTCHA/lockout), 4 environment error, 127 skipped:
Playwright/Chromium is not installed (install hint printed; not a failure).
"""

import argparse
import ipaddress
import json
import os
import re
import secrets
import socket
import sys
import time
from urllib.parse import urlsplit

HARD_MAX_REQUESTS = 300
CONFIRM_THRESHOLD = 120
DEFAULT_MAX_REQUESTS = 80
DEFAULT_RATE = 2.0
WRAPPERS = ("script", "xmp", "iframe", "noembed", "noframes", "noscript")
BLOCKED_HOSTS = {"metadata.google.internal"}
CAPTCHA_RE = re.compile(r"captcha|verify you are (human|not a robot)|are you a robot",
                        re.IGNORECASE)
CSP_CDN_HOSTS = ("cdnjs.cloudflare.com", "googleapis.com", "unpkg.com",
                 "cdn.jsdelivr.net")


def die(code, message):
    print(f"probe_mxss: {message}", file=sys.stderr)
    raise SystemExit(code)


def is_private_host(host):
    """True for localhost names, IP literals in non-public ranges, and the
    well-known metadata hosts. Hostnames that are not IP literals are
    resolved once; an unresolvable name is not itself private."""
    lower = host.lower().rstrip(".")
    if lower in ("localhost",) or lower.endswith(".localhost") or lower.endswith(".local"):
        return True
    if lower in BLOCKED_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(lower)
        return not ip.is_global
    except ValueError:
        pass
    try:
        resolved = socket.gethostbyname(lower)
        return not ipaddress.ip_address(resolved).is_global
    except (socket.gaierror, ValueError):
        return False


def check_scope(base_url, scope_file):
    try:
        with open(scope_file, "r", encoding="utf-8") as fh:
            scope_text = fh.read()
    except OSError as exc:
        die(2, f"cannot read scope file {scope_file}: {exc}")
    host = urlsplit(base_url).hostname or ""
    if not host:
        die(2, "base URL has no hostname")
    if host not in scope_text:
        die(2, f"host {host} is not listed in scope file {scope_file}; "
               "record program/scope/policy in scope.md first (mx.1)")
    if is_private_host(host):
        # Private/localhost/metadata hosts are refused unless explicitly
        # listed in scope.md; reaching this line means the host IS listed.
        print(f"probe_mxss: note: private host {host} explicitly listed in scope",
              file=sys.stderr)


def parse_mxss_payloads(path):
    """Return {group: [payload, ...]}; '#' lines are comments, '# @group x'
    starts a group. Payload lines keep their exact text."""
    groups = {}
    current = None
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                match = re.match(r"\s*#\s*@group\s+(\S+)", line)
                if match:
                    current = match.group(1)
                    groups.setdefault(current, [])
                continue
            if current is None:
                die(2, f"payload file {path}: payload line before any '# @group'")
            groups[current].append(line)
    return groups


def parse_tt_probes(path):
    """Return [(probe_id, input), ...]; tab-separated, '#' lines are comments."""
    probes = []
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            if "\t" not in line:
                die(2, f"probe file {path}: expected '<probe-id>\\t<input>': {line[:40]!r}")
            probe_id, value = line.split("\t", 1)
            probes.append((probe_id.strip(), value))
    return probes


def write_0600(path, text):
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, text.encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


class Budget:
    def __init__(self, max_requests, rate):
        self.max_requests = max_requests
        self.rate = rate
        self.used = 0

    def spend(self, n=1):
        self.used += n
        if self.used > self.max_requests:
            die(2, f"request budget exceeded ({self.used} > {self.max_requests})")

    def pace(self):
        time.sleep(1.0 / self.rate)


def load_page(page, url, budget):
    budget.spend(1)
    try:
        response = page.goto(url, wait_until="domcontentloaded", timeout=30000)
    except Exception as exc:  # noqa: BLE001 - Playwright raises TimeoutError etc.
        die(4, f"page load failed for {url}: {exc}")
    status = response.status if response is not None else 0
    if status == 429:
        die(3, "blocked: HTTP 429 (rate limiting) — control recorded as working")
    if status in (401, 403):
        title = page.title() or ""
        if CAPTCHA_RE.search(title):
            die(3, f"blocked: HTTP {status} with CAPTCHA signal — control recorded as working")
    title = page.title() or ""
    if CAPTCHA_RE.search(title):
        die(3, "blocked: CAPTCHA signal on page — control recorded as working")
    return response


def parse_csp_directives(csp):
    """Parse a CSP header value into {directive: [tokens, ...]}."""
    directives = {}
    for part in csp.split(";"):
        tokens = part.split()
        if tokens:
            directives[tokens[0]] = tokens[1:]
    return directives


def csp_bypass_checks(directives):
    """Conditional CSP-bypass observations derived from the recorded CSP
    only (no request is sent, no gadget is executed, nothing is loaded from
    an external host). Each entry names the bypass class, whether its
    condition holds on this target, and what the operator still has to
    check by hand in mx.2. A class whose condition holds is an observation,
    never a finding, until mx.6 clean replay shows a canary execution.
    Nonce reuse and base-uri appear in more than one source — listed once."""
    script_src = directives.get("script-src", [])
    has_nonce = any(tok.startswith("'nonce-") for tok in script_src)
    return [
        {"check": "nonce-reuse",
         "applies": has_nonce,
         "detail": "nonce present in script-src; compare the nonce value "
                   "across two responses of the same page (mx.2 manual "
                   "sub-check) — a repeated value is a reused nonce"},
        {"check": "dangling-markup-leak",
         "applies": has_nonce,
         "detail": "nonce present; check statically whether "
                   "attacker-controlled markup can be injected before the "
                   "nonce-bearing script (unclosed tag/attribute). No "
                   "exfiltration markup is sent"},
        {"check": "base-uri-hijack",
         "applies": "base-uri" not in directives,
         "detail": "no base-uri directive; record relative <script src> "
                   "paths from analyzed JS — hijackable via an injected "
                   "<base> only if a canary proves it on clean replay"},
        {"check": "allowlisted-cdn-jsonp-angular-gadget",
         "applies": any(any(host in tok for host in CSP_CDN_HOSTS)
                        for tok in script_src),
         "detail": "allow-listed CDN host in script-src; look statically "
                   "for a JSONP endpoint or an AngularJS gadget "
                   "(angular.min.js + ng-app) on that host"},
        {"check": "script-src-self-same-origin-js-reflection",
         "applies": "'self'" in script_src,
         "detail": "script-src 'self'; look statically for a same-origin "
                   "upload serving .js or an endpoint reflecting JS "
                   "(open-redirect-to-JSON, JSONP)"},
        {"check": "css-nonce-leak-exposure",
         "applies": has_nonce,
         "detail": "nonce present; check statically whether "
                   "script[nonce] elements exist in the DOM and "
                   "attacker-controlled <style> can reach the page. "
                   "Observation only — never build a background:url "
                   "exfiltration rule"},
        {"check": "strict-dynamic-gadget-surface",
         "applies": "'strict-dynamic'" in script_src,
         "detail": "strict-dynamic present; trusted scripts may create "
                   "new scripts — record allow-listed scripts as gadget "
                   "surface (static only)"},
    ]


def fingerprint(page, response, canary):
    headers = {}
    if response is not None:
        try:
            headers = response.headers
        except Exception:  # noqa: BLE001 - best effort
            headers = {}
    csp = headers.get("content-security-policy", "") or ""
    csp_report = headers.get("content-security-policy-report-only", "") or ""
    state = page.evaluate(
        """() => {
          const out = {dompurify_present: false, dompurify_version: null,
                       trusted_types_present: false, default_policy_present: false};
          if (typeof DOMPurify !== 'undefined' && DOMPurify) {
            out.dompurify_present = true;
            out.dompurify_version = DOMPurify.version || null;
          }
          if (typeof trustedTypes !== 'undefined' && trustedTypes) {
            out.trusted_types_present = true;
            try { out.default_policy_present = !!trustedTypes.defaultPolicy; }
            catch (e) { out.default_policy_present = false; }
          }
          return out;
        }"""
    )
    state["csp"] = csp
    state["csp_report_only"] = csp_report
    state["csp_trusted_types"] = ("require-trusted-types-for" in csp
                                  or "trusted-types" in csp)
    directives = parse_csp_directives(csp)
    state["csp_directives"] = directives
    state["csp_bypass_checks"] = csp_bypass_checks(directives)
    state["canary"] = canary
    return state


def run_canaries(page, groups, wanted, canary, wrapper, budget):
    present = page.evaluate("() => (typeof DOMPurify !== 'undefined' && !!DOMPurify)")
    if not present:
        die(4, "sanitizer not loaded on this page (DOMPurify undefined); "
               "pick the page from mx.2 that loads it")
    original_title = page.title() or ""
    console_hits = []
    page.on("console", lambda msg: console_hits.append(msg.text)
            if canary in msg.text else None)
    results = []
    fired = 0
    for group in wanted:
        for payload in groups.get(group, []):
            budget.spend(1)  # one unit per canary (page eval + its img 404 GET)
            budget.pace()
            test = payload.replace("__CANARY__", canary)
            page.evaluate(
                """([input, wrapper]) => {
                  const clean = DOMPurify.sanitize(input);
                  const host = document.createElement('div');
                  host.id = 'humus-mxss-probe';
                  document.body.appendChild(host);
                  if (wrapper) { host.innerHTML = '<' + wrapper + '>' + clean + '</' + wrapper + '>'; }
                  else { host.innerHTML = clean; }
                  window.__humus_mxss_sanitized = clean;
                }""",
                [test, wrapper],
            )
            page.wait_for_timeout(700)  # let onerror handlers fire
            observed = page.evaluate(
                """() => {
                  const host = document.getElementById('humus-mxss-probe');
                  const rendered = host ? host.outerHTML : null;
                  if (host) { host.remove(); }
                  return {title: document.title, rendered: rendered,
                          sanitized: window.__humus_mxss_sanitized || null};
                }"""
            )
            title_hit = observed["title"] == canary
            console_hit = any(canary in text for text in console_hits)
            console_hits.clear()
            if title_hit or console_hit:
                fired += 1
            results.append({
                "group": group,
                "payload": test,
                "sanitized": observed["sanitized"],
                "post_render_outer_html": (observed["rendered"] or "")[:2000],
                "executed": bool(title_hit or console_hit),
                "title_changed": bool(title_hit),
                "console_marker": bool(console_hit),
            })
            page.evaluate("([t]) => { document.title = t; }", [original_title])
            if fired:
                print(f"probe_mxss: canary fired in group {group}; "
                      "stopping at first confirmed execution per surface")
                return results, fired
    return results, fired


def run_round_trip(page, groups, wanted, canary, budget):
    """mXSS innerHTML round-trip renormalization test (cf. hunt-xss
    sanitizer-bypass method): sanitize a canary, insert via innerHTML,
    re-serialize the host (host.innerHTML), re-insert the re-serialized
    string into a fresh host, and record whether the second parse mutates
    into an executing form. Canary-only, in the operator's own session.
    Returns (results, fired); stops at the first execution per surface."""
    present = page.evaluate("() => (typeof DOMPurify !== 'undefined' && !!DOMPurify)")
    if not present:
        die(4, "sanitizer not loaded on this page (DOMPurify undefined); "
               "pick the page from mx.2 that loads it")
    original_title = page.title() or ""
    console_hits = []
    page.on("console", lambda msg: console_hits.append(msg.text)
            if canary in msg.text else None)
    results = []
    fired = 0
    for group in wanted:
        for payload in groups.get(group, []):
            budget.spend(1)  # one unit per round-trip test
            budget.pace()
            test = payload.replace("__CANARY__", canary)
            observed = page.evaluate(
                """([input]) => {
                  const clean = DOMPurify.sanitize(input);
                  const host = document.createElement('div');
                  host.id = 'humus-mxss-roundtrip';
                  document.body.appendChild(host);
                  host.innerHTML = clean;
                  const reserialized = host.innerHTML;
                  host.remove();
                  const host2 = document.createElement('div');
                  host2.id = 'humus-mxss-roundtrip-2';
                  document.body.appendChild(host2);
                  host2.innerHTML = reserialized;
                  const rendered = host2.outerHTML;
                  host2.remove();
                  return {first_pass: clean, reserialized: reserialized,
                          rendered: rendered};
                }""",
                [test],
            )
            page.wait_for_timeout(700)  # let onerror handlers fire
            title = page.evaluate("() => document.title")
            title_hit = title == canary
            console_hit = any(canary in text for text in console_hits)
            console_hits.clear()
            if title_hit or console_hit:
                fired += 1
            results.append({
                "group": group,
                "payload": test,
                "first_pass_sanitized": observed["first_pass"],
                "reserialized": (observed["reserialized"] or "")[:2000],
                "post_second_parse_outer_html": (observed["rendered"] or "")[:2000],
                "mutated_on_reserialize":
                    observed["reserialized"] != observed["first_pass"],
                "executed": bool(title_hit or console_hit),
                "title_changed": bool(title_hit),
                "console_marker": bool(console_hit),
            })
            page.evaluate("([t]) => { document.title = t; }", [original_title])
            if fired:
                print("probe_mxss: canary fired on round-trip re-parse in group "
                      f"{group}; stopping at first confirmed execution per surface")
                return results, fired
    return results, fired


def check_config_weakening(page, canary, budget):
    """Conditional sanitizer-config-weakening check (cf. hypnguyen1209
    DOMPurify config gadget): inside the operator's own browser session
    only, record the baseline sanitize output for a canary <img>, then set
    Object.prototype.ALLOWED_ATTR to ["onerror", "src"], re-sanitize, and
    record whether the canary handler survives. The prototype property is
    deleted afterwards. No __proto__ payload is sent to the server and no
    state outside this page context is touched. A weakened result only
    proves the pinned sanitizer reads its config from the prototype; it
    becomes a candidate only with separate static evidence of a
    target-side __proto__ / merge sink, and a finding only after mx.6
    clean replay."""
    present = page.evaluate("() => (typeof DOMPurify !== 'undefined' && !!DOMPurify)")
    if not present:
        die(4, "sanitizer not loaded on this page (DOMPurify undefined); "
               "pick the page from mx.2 that loads it")
    original_title = page.title() or ""
    probe = f"<img src=x onerror=document.title='{canary}'>"
    budget.spend(1)  # one unit for the fixed config probe
    budget.pace()
    page.evaluate(
        """([probe]) => {
          const clean = DOMPurify.sanitize(probe);
          const host = document.createElement('div');
          host.id = 'humus-mxss-config-probe';
          document.body.appendChild(host);
          host.innerHTML = clean;
          window.__humus_mxss_config_baseline = clean;
        }""",
        [probe],
    )
    page.wait_for_timeout(500)  # let onerror handlers fire
    baseline_executed = page.evaluate("([c]) => document.title === c", [canary])
    baseline = page.evaluate(
        """([t]) => {
          const host = document.getElementById('humus-mxss-config-probe');
          if (host) { host.remove(); }
          document.title = t;
          return window.__humus_mxss_config_baseline || null;
        }""",
        [original_title],
    )
    page.evaluate(
        """([probe]) => {
          try { Object.prototype.ALLOWED_ATTR = ["onerror", "src"]; } catch (e) {}
          const clean = DOMPurify.sanitize(probe);
          const host = document.createElement('div');
          host.id = 'humus-mxss-config-probe';
          document.body.appendChild(host);
          host.innerHTML = clean;
          window.__humus_mxss_config_weakened = clean;
        }""",
        [probe],
    )
    page.wait_for_timeout(500)  # let onerror handlers fire
    weakened_executed = page.evaluate("([c]) => document.title === c", [canary])
    weakened, restored = page.evaluate(
        """([t]) => {
          const host = document.getElementById('humus-mxss-config-probe');
          if (host) { host.remove(); }
          document.title = t;
          try { delete Object.prototype.ALLOWED_ATTR; } catch (e) {}
          return [window.__humus_mxss_config_weakened || null,
                  !("ALLOWED_ATTR" in Object.prototype)];
        }""",
        [original_title],
    )
    return {
        "probe": probe,
        "baseline_sanitized": baseline,
        "baseline_executed": bool(baseline_executed),
        "weakened_sanitized": weakened,
        "weakened_executed": bool(weakened_executed),
        "config_weakened_by_prototype":
            bool(weakened_executed and not baseline_executed),
        "prototype_restored": bool(restored),
    }


def run_trusted_types(page, probes, canary, policy_expr, budget):
    budget.spend(1)
    budget.pace()
    probe_inputs = {pid: value.replace("__CANARY__", canary) for pid, value in probes}
    outcome = page.evaluate(
        """([inputs, policyExpr]) => {
          const out = {enforced: null, default_policy: null, named_policy: null};
          try {
            const el = document.createElement('div');
            el.innerHTML = '<b>humus-tt-enforcement-probe</b>';
            out.enforced = false;
          } catch (e) { out.enforced = (e && e.name === 'TypeError'); }
          function testPolicy(policy) {
            if (!policy) { return null; }
            const res = {};
            for (const kind of ['createHTML', 'createScriptURL', 'createScript']) {
              const input = inputs[kind] || inputs['tt-html'] || '';
              try {
                if (typeof policy[kind] !== 'function') { res[kind] = {verdict: 'absent'}; continue; }
                const output = policy[kind](input);
                res[kind] = {verdict: (output === input) ? 'pass-through' : 'sanitizes',
                             output_is_input: (output === input)};
              } catch (e) { res[kind] = {verdict: 'error', error: String(e && e.name || e)}; }
            }
            return res;
          }
          try {
            if (typeof trustedTypes !== 'undefined' && trustedTypes && trustedTypes.defaultPolicy) {
              out.default_policy = testPolicy(trustedTypes.defaultPolicy);
            }
          } catch (e) { out.default_policy = {error: String(e && e.name || e)}; }
          if (policyExpr) {
            try {
              const named = eval(policyExpr);
              out.named_policy = testPolicy(named);
            } catch (e) { out.named_policy = {error: String(e && e.name || e)}; }
          }
          return out;
        }""",
        [probe_inputs, policy_expr or ""],
    )
    # Probe inputs are keyed by callback name (createHTML / createScriptURL /
    # createScript) so the page function can look each callback's input up
    # directly; inputs are compared as strings and never assigned to a sink.
    return outcome


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Playwright prober for sanitizer mXSS canaries and "
                    "Trusted Types pass-through (canary-only, authorized targets).")
    parser.add_argument("--base-url", required=True, help="In-scope base URL")
    parser.add_argument("--page", default="/", help="Page path that loads the sanitizer")
    parser.add_argument("--payload-file", help="Canary/probe data file")
    parser.add_argument("--groups", help="Comma-separated canary groups to run")
    parser.add_argument("--wrapper", choices=list(WRAPPERS),
                        help="Re-contextualization wrapper element")
    parser.add_argument("--fingerprint-only", action="store_true")
    parser.add_argument("--round-trip", action="store_true",
                        help="Also run the innerHTML round-trip renormalization "
                             "test for the authorized groups (sanitize -> "
                             "innerHTML -> re-serialize -> re-insert)")
    parser.add_argument("--check-config-weakening", action="store_true",
                        help="Also run the conditional sanitizer-config "
                             "weakening check (Object.prototype.ALLOWED_ATTR "
                             "gadget, operator's own session only)")
    parser.add_argument("--trusted-types", action="store_true")
    parser.add_argument("--tt-policy-expr", default="",
                        help="JS expression evaluating to a named policy object "
                             "(only if the page exposes it, e.g. window.myPolicy)")
    parser.add_argument("--canary", help="Run token (default: random humus-mxss-*)")
    parser.add_argument("--scope-file", required=True,
                        help="workspace/<target>/analyzed/xss-mxss/scope.md "
                             "(host must be listed)")
    parser.add_argument("--rate", type=float, default=DEFAULT_RATE,
                        help="Requests per second (default 2.0; 0 is rejected)")
    parser.add_argument("--max-requests", type=int, default=DEFAULT_MAX_REQUESTS)
    parser.add_argument("--confirm-authorized", action="store_true")
    parser.add_argument("--show-browser", action="store_true")
    parser.add_argument("--out", required=True, help="Results output path")
    args = parser.parse_args(argv)

    if args.rate <= 0:
        die(2, "--rate 0 is rejected; use a positive rate (default 2.0)")
    if args.max_requests > HARD_MAX_REQUESTS:
        die(2, f"--max-requests hard cap is {HARD_MAX_REQUESTS}")
    if args.max_requests > CONFIRM_THRESHOLD and not args.confirm_authorized:
        die(2, f"more than {CONFIRM_THRESHOLD} requests requires --confirm-authorized")
    if args.wrapper and not args.payload_file:
        die(2, "--wrapper needs --payload-file")
    if not args.fingerprint_only and not args.payload_file:
        die(2, "canary/Trusted Types mode needs --payload-file")

    base = args.base_url.rstrip("/")
    check_scope(base, args.scope_file)
    canary = args.canary or ("humus-mxss-" + secrets.token_hex(4))
    budget = Budget(args.max_requests, args.rate)
    url = base + (args.page if args.page.startswith("/") else "/" + args.page)

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        # Graceful skip (cf. shuvonsec/claude-bug-bounty dom_xss_harness.py,
        # which prints the install hint and exits 127): a missing browser
        # dependency is not a failure of this skill. Print the install hint
        # and exit 127 so the caller records a skip, installs Playwright +
        # Chromium, and re-runs.
        die(127, "playwright is not installed (skipped, not a failure); "
                 "install with: pip install playwright && "
                 "playwright install chromium")

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=not args.show_browser)
        except Exception as exc:  # noqa: BLE001 - missing browser binary
            # Playwright installed but no Chromium executable: same graceful
            # skip as a missing Playwright — install hint, exit 127.
            if "Executable doesn't exist" in str(exc) \
                    or "playwright install" in str(exc):
                die(127, "chromium is not installed for Playwright "
                         "(skipped, not a failure); install with: "
                         "pip install playwright && playwright install chromium")
            raise
        try:
            page = browser.new_page()
            response = load_page(page, url, budget)
            if args.fingerprint_only:
                state = fingerprint(page, response, canary)
                state["target_url"] = url
                state["requests_used"] = budget.used
                write_0600(args.out, json.dumps(state, indent=2) + "\n")
                print(f"probe_mxss: fingerprint done: "
                      f"sanitizer_present={state['dompurify_present']} "
                      f"version={state['dompurify_version']} "
                      f"trusted_types={state['trusted_types_present']} "
                      f"requests={budget.used}")
                return 1 if not state["dompurify_present"] else 0
            if args.trusted_types:
                probes = parse_tt_probes(args.payload_file)
                # Re-key probe inputs by callback name for the page function.
                by_callback = {                    "createHTML": dict(probes).get("tt-html", ""),
                    "createScriptURL": dict(probes).get("tt-script-url", ""),
                    "createScript": dict(probes).get("tt-script", ""),
                }
                outcome = run_trusted_types(page, list(by_callback.items()),
                                            canary, args.tt_policy_expr, budget)
                rows = ["# trusted_types_enforced: "
                        f"{outcome.get('enforced')}",
                        "policy\tcallback\tverdict\tsink"]
                for label, result in (("defaultPolicy", outcome.get("default_policy")),
                                      ("named-policy", outcome.get("named_policy"))):
                    if not result:
                        rows.append(f"{label}\t-\tabsent\t{label}")
                        continue
                    if isinstance(result, dict) and "error" in result:
                        rows.append(f"{label}\t-\terror\t{label}")
                        continue
                    for callback, detail in sorted(result.items()):
                        rows.append(f"{label}\t{callback}\t"
                                    f"{detail.get('verdict', 'error')}\t{label}")
                write_0600(args.out, "\n".join(rows) + "\n")
                print(f"probe_mxss: trusted-types done: "
                      f"enforced={outcome.get('enforced')} "
                      f"default_policy={'present' if outcome.get('default_policy') else 'absent'} "
                      f"requests={budget.used}")
                return 0
            groups = parse_mxss_payloads(args.payload_file)
            wanted = [g.strip() for g in args.groups.split(",")] if args.groups else list(groups)
            unknown = [g for g in wanted if g not in groups]
            if unknown:
                die(2, f"unknown canary group(s): {', '.join(unknown)}; "
                       f"available: {', '.join(sorted(groups))}")
            results, fired = run_canaries(page, groups, wanted, canary,
                                          args.wrapper, budget)
            payload = {"target_url": url, "canary": canary, "wrapper": args.wrapper,
                       "groups": wanted, "requests_used": budget.used,
                       "fired": fired, "results": results}
            if args.round_trip and not fired:
                rt_results, rt_fired = run_round_trip(page, groups, wanted,
                                                      canary, budget)
                payload["round_trip_results"] = rt_results
                payload["round_trip_fired"] = rt_fired
                fired += rt_fired
            elif args.round_trip:
                # First pass already fired: stop-at-first-hit — no further
                # canaries on this surface.
                payload["round_trip_results"] = []
                payload["round_trip_fired"] = 0
                payload["round_trip_skipped"] = (
                    "first-pass execution already confirmed")
            if args.check_config_weakening:
                # Single fixed probe, not a group sweep; it tests a
                # different property (config surface) than the canaries.
                payload["config_weakening"] = check_config_weakening(
                    page, canary, budget)
            payload["fired"] = fired
            payload["requests_used"] = budget.used
            write_0600(args.out, json.dumps(payload, indent=2) + "\n")
            print(f"probe_mxss: canaries done: tested={len(results)} "
                  f"fired={fired} requests={budget.used}")
            return 0 if fired else 1
        finally:
            browser.close()


if __name__ == "__main__":
    raise SystemExit(main())
