#!/usr/bin/env python3
"""Reflected-XSS canary prober for authorized bug bounty / pentest targets.

Loads each classified candidate URL in the operator's own Playwright Chromium
session and detects canary execution through four channels: document.title
equals the canary token, a console message carries it, the hooked
``window.__cbbx`` sink fires with it, or a browser dialog carries it. The
hook is installed in every fresh browser context before load; payloads call it
only when present (``window.__cbbx&&window.__cbbx(...)``), so a manual probe
without the hook is unaffected. No payload in this skill opens a dialog
deliberately; the dialog listener only records and auto-dismisses dialogs the
page itself raises. Reflection without execution is recorded, never reported
as a finding.

Canary format (single format for this skill): ``cbbx`` plus 10 lowercase hex
characters (14 characters total), e.g. ``cbbx9f3ac2d1e4``. Unique per run,
never reused, no English words (marker discipline). The prober rejects any
other format.

Verifier contract: every result row carries a ``verdict`` and a ``reason``:
  * ``confirmed`` — the canary executed through at least one channel;
  * ``possible``  — the canary is reflected into the DOM but did not execute
    (likely CSP/escaping); never a finding on its own;
  * ``rejected``  — no reflection and no execution;
  * ``skipped``   — the probe could not run (navigation error, stop signal).
Exit codes: 0 = run completed (verdicts are in the JSON, even if all are
rejected); 2 = usage or policy-gate failure; 127 = Playwright missing — a
skip, not a failed run (an install hint is printed).

Policy gates (enforced here, not just in SKILL.md):
  * the target host must resolve to a non-private address unless
    --allow-private-host is given (refuses localhost / RFC-1918 / link-local /
    metadata hosts);
  * default 80 requests, hard cap 300; over 120 requires --confirm-authorized;
  * default rate 2 req/s; --rate 0 (or negative) is rejected;
  * stops immediately on the first 429, lockout, or CAPTCHA signal, and stops
    probing a surface at its first confirmed execution;
  * one fresh browser context per payload (with the Phase 03 storage state
    when one exists) and a 400 ms wait after load so async sinks can fire.

Canary-only: payloads only set document.title, log a console marker, or call
the hooked sink in the operator's own browser. No cookie/localStorage/token
exfiltration, no fetch to an external collector, no keylogging. Results are
written at mode 0600 and only counts are printed to stdout; secrets are
never printed.

Targets file (rf.2/rf.3): TSV with header route, parameter, context, method.
  route is a path (e.g. /search) or an absolute URL; parameter is a query
  parameter name, header:User-Agent / header:Referer, or fragment:<name> for
  a URL-fragment key (injected into the fragment, preserving query-vs-fragment
  placement — the fragment never reaches the server); context is one of
  html-body, attribute, url, js-string, oauth-redirect.

Replay mode (--replay): reads candidates.tsv instead (route, parameter,
context, payload columns) and replays each row once with the fresh canary.

    python3 probe_xss.py --base https://app.example.com \\
        --targets workspace/app.example.com/analyzed/xss-reflected/targets.tsv \\
        --payload-dir skills/04b-xss-reflected/payloads --canary cbbx9f3ac2d1e4 \\
        --out workspace/app.example.com/analyzed/xss-reflected/probe-results.json \\
        --candidates workspace/app.example.com/analyzed/xss-reflected/candidates.tsv \\
        --rate 2 --max-requests 80
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.parse

try:
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover - exercised only without the dep
    sync_playwright = None  # type: ignore[assignment]

SKILL = "xss-reflected"
DEFAULT_MAX_REQUESTS = 80
HARD_MAX_REQUESTS = 300
CONFIRM_THRESHOLD = 120
DEFAULT_RATE = 2.0
ASYNC_SINK_WAIT_MS = 400
CAPTCHA_WORDS = ("captcha", "are you a robot", "verify you are human")
CANARY_RE = re.compile(r"^cbbx[0-9a-f]{10}$")
PLAYWRIGHT_HINT = ("Playwright is not installed. Install it to run this prober:\n"
                   "  pip install playwright && playwright install chromium")

CONTEXT_FILES = {
    "html-body": "html-body.txt",
    "attribute": "attribute.txt",
    "url": "url.txt",
    "js-string": "js-string.txt",
    "oauth-redirect": "oauth-redirect.txt",
}
# Extra payload files usable only via --payload-file (second-pass fallback).
EXTRA_PAYLOAD_FILES = ("waf-bypass.txt",)


def fail(message: str) -> "SystemExit":
    print(f"ERROR: {message}", file=sys.stderr)
    return SystemExit(2)


def check_host(base_url: str, allow_private: bool) -> str:
    """Refuse localhost / RFC-1918 / link-local / metadata hosts unless allowed."""
    host = urllib.parse.urlparse(base_url).hostname
    if not host:
        raise ValueError("base URL has no hostname")
    if host in ("localhost",) or host.endswith(".localhost"):
        if not allow_private:
            raise ValueError(f"host {host} is loopback; refusing without --allow-private-host")
        return host
    try:
        resolved = socket.gethostbyname(host)
    except socket.gaierror as exc:
        raise ValueError(f"cannot resolve host {host}: {exc}") from exc
    addr = ipaddress.ip_address(resolved)
    if (addr.is_private or addr.is_loopback or addr.is_link_local
            or addr.is_reserved or addr.is_multicast):
        if not allow_private:
            raise ValueError(
                f"host {host} resolves to {resolved}, a private/loopback/link-local "
                "address; refusing without --allow-private-host"
            )
    return host


def load_payloads(payload_dir: str, context: str, only_file: str | None) -> list[str]:
    name = only_file or CONTEXT_FILES[context]
    path = os.path.join(payload_dir, name)
    with open(path, encoding="utf-8") as fh:
        return [line.rstrip("\n") for line in fh if line.strip() and not line.startswith("#")]


def read_rows(path: str, replay: bool) -> list[dict]:
    with open(path, encoding="utf-8") as fh:
        header = fh.readline().rstrip("\n").split("\t")
        rows = []
        for line in fh:
            if not line.strip():
                continue
            parts = line.rstrip("\n").split("\t")
            row = dict(zip(header, parts))
            if replay:
                for key in ("route", "parameter", "context", "payload"):
                    if key not in row or not row[key]:
                        raise ValueError(f"candidates row missing {key}: {line.strip()}")
            else:
                for key in ("route", "parameter", "context"):
                    if key not in row or not row[key]:
                        raise ValueError(f"targets row missing {key}: {line.strip()}")
                if row["context"] not in CONTEXT_FILES:
                    raise ValueError(f"unknown context {row['context']!r} in {line.strip()}")
            rows.append(row)
        return rows


def build_url(base: str, route: str, param: str, payload: str) -> tuple[str, dict]:
    """Return (url, extra_headers).

    Header probes return the base route URL with the payload as a header.
    Fragment probes (parameter=fragment:<name>) inject into the URL fragment,
    preserving whether the parameter lived in the query string or the fragment
    (the fragment never reaches the server). Query probes append to the query
    string and preserve any existing fragment.
    """
    url = route if route.startswith(("http://", "https://")) else urllib.parse.urljoin(base + "/", route.lstrip("/"))
    if param.startswith("header:"):
        return url, {param.split(":", 1)[1]: payload}
    parts = urllib.parse.urlparse(url)
    if param.startswith("fragment:"):
        name = param.split(":", 1)[1]
        frag = urllib.parse.parse_qsl(parts.fragment, keep_blank_values=True)
        frag = [(k, v) for k, v in frag if k != name]
        frag.append((name, payload))
        return urllib.parse.urlunparse(parts._replace(fragment=urllib.parse.urlencode(frag))), {}
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    query.append((param, payload))
    return urllib.parse.urlunparse(parts._replace(query=urllib.parse.urlencode(query))), {}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Reflected-XSS canary prober (operator's own session only)")
    parser.add_argument("--base", required=True, help="In-scope base URL, e.g. https://app.example.com")
    parser.add_argument("--targets", required=True, help="targets.tsv (or candidates.tsv with --replay)")
    parser.add_argument("--payload-dir", required=True, help="Directory with per-context payload .txt files")
    parser.add_argument("--canary", required=True, help="Unique run canary token, format cbbx + 10 lowercase hex, e.g. cbbx9f3ac2d1e4")
    parser.add_argument("--payload-file", default=None, help="Force one payload file for all rows (rf.3, or waf-bypass.txt second pass)")
    parser.add_argument("--storage-state", default=None, help="Phase 03 storage state JSON (operator's own session)")
    parser.add_argument("--out", required=True, help="Results JSON path (written mode 0600)")
    parser.add_argument("--candidates", default=None, help="Candidates TSV path (rows that executed)")
    parser.add_argument("--shot", default=None, help="Screenshot path for the first CONFIRMED hit (optional)")
    parser.add_argument("--rate", type=float, default=DEFAULT_RATE, help="Requests per second, default 2; 0 is rejected")
    parser.add_argument("--max-requests", type=int, default=DEFAULT_MAX_REQUESTS, help="Default 80, hard cap 300")
    parser.add_argument("--confirm-authorized", action="store_true", help="Required when --max-requests > 120")
    parser.add_argument("--allow-private-host", action="store_true",
                        help="Allow localhost/RFC-1918/metadata hosts only when explicitly in scope")
    parser.add_argument("--replay", action="store_true", help="Replay candidates.tsv once with a fresh canary")
    parser.add_argument("--headless", type=lambda v: v.lower() != "false", default=True)
    args = parser.parse_args(argv)

    if args.rate <= 0:
        raise fail("--rate must be > 0; --rate 0 is rejected")
    if args.max_requests < 1 or args.max_requests > HARD_MAX_REQUESTS:
        raise fail(f"--max-requests must be 1..{HARD_MAX_REQUESTS}")
    if args.max_requests > CONFIRM_THRESHOLD and not args.confirm_authorized:
        raise fail("--max-requests > 120 requires --confirm-authorized")
    if "__CANARY__" in args.canary or not args.canary.strip():
        raise fail("--canary must be a real run token, not the __CANARY__ placeholder")
    if not CANARY_RE.match(args.canary):
        raise fail("--canary must match the skill's single format: cbbx + 10 lowercase "
                   "hex characters (e.g. cbbx9f3ac2d1e4)")
    allowed_payload_files = set(CONTEXT_FILES.values()) | set(EXTRA_PAYLOAD_FILES)
    if args.payload_file and args.payload_file not in allowed_payload_files:
        raise fail(f"unknown --payload-file {args.payload_file!r}")

    try:
        host = check_host(args.base, args.allow_private_host)
    except ValueError as exc:
        raise fail(str(exc)) from exc

    rows = read_rows(args.targets, args.replay)

    if sync_playwright is None:  # graceful skip: missing dependency, not a failure
        print(f"[-] {PLAYWRIGHT_HINT}", file=sys.stderr)
        return 127

    if args.shot:
        os.makedirs(os.path.dirname(os.path.abspath(args.shot)), exist_ok=True)

    payload_cache: dict[str, list[str]] = {}
    results: list[dict] = []
    candidates: list[dict] = []
    sent = 0
    stopped_reason = ""
    executed_surfaces: set[tuple[str, str, str]] = set()
    shot_taken = False
    delay = 1.0 / args.rate
    context_kwargs: dict = {}
    if args.storage_state:
        context_kwargs["storage_state"] = args.storage_state

    with sync_playwright() as pw:
        try:
            browser = pw.chromium.launch(headless=args.headless)
        except Exception as exc:  # noqa: BLE001 - missing browser binary
            # Playwright installed but no Chromium executable: same graceful
            # skip as a missing Playwright — install hint, exit 127.
            if "Executable doesn't exist" in str(exc) \
                    or "playwright install" in str(exc):
                print(f"[-] {PLAYWRIGHT_HINT}", file=sys.stderr)
                return 127
            raise
        try:
            for row in rows:
                surface = (row["route"], row["parameter"], row["context"])
                if surface in executed_surfaces:
                    continue  # stop probing a surface at its first confirmed execution
                if args.replay:
                    # Candidates store the payload with the ORIGINAL run
                    # canary already substituted, so swap that token
                    # (row["canary"]) for the fresh replay canary. A
                    # literal __CANARY__ placeholder is handled too.
                    old = row.get("canary") or ""
                    base_payload = row["payload"]
                    if old:
                        base_payload = base_payload.replace(old, args.canary)
                    payloads = [base_payload.replace("__CANARY__", args.canary)]
                else:
                    if row["context"] not in payload_cache:
                        payload_cache[row["context"]] = load_payloads(
                            args.payload_dir, row["context"], args.payload_file)
                    payloads = [p.replace("__CANARY__", args.canary).replace("__TARGET__", host)
                                for p in payload_cache[row["context"]]]
                for payload in payloads:
                    if sent >= args.max_requests:
                        stopped_reason = f"request budget reached ({args.max_requests})"
                        break
                    url, extra_headers = build_url(args.base, row["route"], row["parameter"], payload)
                    # One fresh browser context per payload, so state (cookies,
                    # storage, service workers) from an earlier payload can
                    # never leak into the next verdict.
                    ctx = browser.new_context(**context_kwargs)
                    page = ctx.new_page()
                    if extra_headers:
                        # Header probes (header:User-Agent etc.): headers
                        # are set on the context, not on goto — Playwright's
                        # page.goto() takes no extra_http_headers argument.
                        ctx.set_extra_http_headers(extra_headers)
                    fired_markers: set[str] = set()
                    console_messages: list[str] = []
                    dialog_messages: list[str] = []
                    # Triple-channel detection: hooked sink + dialog + console.
                    # The hook is installed before load; payloads call it only
                    # when present. Dialogs are auto-dismissed so a dialog
                    # can never hang the run.
                    page.expose_function("__cbbx", lambda m: fired_markers.add(m))
                    page.on("dialog", lambda d: (dialog_messages.append(d.message), d.dismiss()))
                    page.on("console", lambda msg: console_messages.append(msg.text))
                    try:
                        response = page.goto(url, wait_until="domcontentloaded",
                                             timeout=30000)
                        page.wait_for_timeout(ASYNC_SINK_WAIT_MS)  # let async sinks fire
                    except Exception as exc:  # navigation failure: record, keep going
                        results.append({**row, "url": url, "status": None, "reflected": False,
                                        "executed": False, "verdict": "skipped",
                                        "reason": f"navigation failed: {type(exc).__name__}: {str(exc)[:200]}"})
                        sent += 1
                        ctx.close()
                        time.sleep(delay)
                        continue
                    sent += 1
                    status = response.status if response else None
                    try:
                        content = page.content()
                    except Exception:
                        content = ""
                    title = ""
                    try:
                        title = page.title()
                    except Exception:
                        title = ""
                    body_text = (title + " " + content[:2000]).lower()
                    if status == 429 or any(word in body_text for word in CAPTCHA_WORDS):
                        stopped_reason = f"stop signal: status={status} captcha/lockout text"
                        results.append({**row, "url": url, "status": status, "reflected": False,
                                        "executed": False, "verdict": "skipped",
                                        "reason": stopped_reason})
                        ctx.close()
                        break
                    channels: list[str] = []
                    if title == args.canary:
                        channels.append("title")
                    if any(args.canary in m for m in console_messages):
                        channels.append("console")
                    if args.canary in fired_markers:
                        channels.append("__cbbx")
                    if any(args.canary in m for m in dialog_messages):
                        channels.append("dialog")
                    reflected = args.canary in content
                    executed = bool(channels)
                    csp_blocked = "Content Security Policy" in " ".join(console_messages) or \
                        "violates the following Content Security Policy" in " ".join(console_messages)
                    if executed:
                        verdict = "confirmed"
                        reason = f"canary executed via {','.join(channels)}"
                    elif reflected:
                        verdict = "possible"
                        reason = "canary reflected into DOM but did not execute (likely CSP/escaping)"
                        if csp_blocked:
                            reason += "; CSP violation reported"
                    else:
                        verdict = "rejected"
                        reason = "no reflection or execution"
                        if csp_blocked:
                            reason += "; CSP violation reported"
                    result = {**row, "url": url, "status": status, "reflected": reflected,
                              "executed": executed, "csp_blocked": csp_blocked,
                              "channels": channels, "verdict": verdict, "reason": reason}
                    if executed and args.shot and not shot_taken:
                        try:
                            page.screenshot(path=args.shot)
                            result["screenshot"] = args.shot
                            shot_taken = True
                        except Exception:
                            pass
                    ctx.close()
                    results.append(result)
                    if executed:
                        executed_surfaces.add(surface)
                        candidates.append({**row, "payload": payload, "canary": args.canary})
                        break  # stop probing this surface at first confirmed execution
                    time.sleep(delay)
                if stopped_reason:
                    break
        finally:
            browser.close()

    out_path = args.out
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    summary = {v: sum(1 for r in results if r.get("verdict") == v)
               for v in ("confirmed", "possible", "rejected", "skipped")}
    payload_out = {"skill": SKILL, "base": args.base, "canary": args.canary,
                   "replay": args.replay, "requests_sent": sent,
                   "stopped_reason": stopped_reason, "summary": summary,
                   "results": results}
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(payload_out, fh, indent=2)
    os.chmod(out_path, 0o600)

    if args.candidates and candidates:
        mode = "a" if args.replay and os.path.exists(args.candidates) else "w"
        with open(args.candidates, mode, encoding="utf-8") as fh:
            if mode == "w":
                fh.write("route\tparameter\tcontext\tpayload\tcanary\n")
            for cand in candidates:
                fh.write("\t".join([cand["route"], cand["parameter"], cand["context"],
                                    cand["payload"], cand["canary"]]) + "\n")
        os.chmod(args.candidates, 0o600)

    print(f"requests_sent={sent} confirmed={summary['confirmed']} possible={summary['possible']} "
          f"rejected={summary['rejected']} skipped={summary['skipped']} "
          f"candidates={len(candidates)} stopped={stopped_reason or 'no'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
