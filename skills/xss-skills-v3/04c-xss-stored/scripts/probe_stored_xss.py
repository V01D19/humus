#!/usr/bin/env python3
"""Playwright submit + render prober for one stored-XSS canary.

Submits a canary-only payload as account A, renders it as account B, and
records whether the canary executed (document.title change or console
marker) in B's own session. Canary-only: the payload changes the title or
writes a console marker. It never reads cookies, localStorage, or tokens,
never fetches an external collector, and never touches another user's data.

Policy gates enforced here:
  * --target host must match the base/submit/render hosts.
  * localhost / RFC-1918 / link-local / metadata hosts are refused unless
    --confirm-private-host is passed (host explicitly listed in scope).
  * rate default 2 req/s; --rate 0 is rejected.
  * default 80 requests per run, hard cap 300; >120 needs
    --confirm-authorized.
  * stops (exit 5) on the first 429 / lockout / CAPTCHA signal.
  * --baseline renders the render URL as account B without submitting, to
    record the pre-payload baseline for a field (payload id "baseline").
  * missing Playwright/Chromium exits 127 (skipped) with an install hint,
    not a failure.
  * results are written at mode 0600; secrets are never printed.

Run token format: cbbx + 10 lowercase hex chars (e.g. cbbx9f3a1c7d2e).
A token in any other format prints a warning but still runs.

Usage: see --help. One canary per invocation.
Exit codes: 0 completed, 2 Playwright/Chromium failure,
3 scope/host, 4 rate/confirm/count, 5 lockout/429/CAPTCHA,
6 missing input, 127 skipped: Playwright/Chromium not installed
(install hint printed; not a failure).
"""

import argparse
import ipaddress
import json
import os
import re
import socket
import sys
import time
import urllib.parse

MAX_REQUESTS = 300
DEFAULT_REQUESTS = 80
CONFIRM_THRESHOLD = 120

# Single canary format for this skill: cbbx + 10 lowercase hex chars.
TOKEN_RE = re.compile(r"^cbbx[0-9a-f]{10}$")


def fail(code, message):
    print(f"error: {message}", file=sys.stderr)
    return code


def warn_token_format(token):
    if not TOKEN_RE.match(token or ""):
        print("warning: token should be cbbx + 10 lowercase hex chars "
              "(e.g. cbbx9f3a1c7d2e); a non-random or English-word marker "
              "risks false positives", file=sys.stderr)


def skip_missing_playwright():
    print("Playwright is not installed (or Chromium is missing).",
          file=sys.stderr)
    print("Install it with: pip install playwright && "
          "playwright install chromium", file=sys.stderr)
    print("Skipped, not a failure (exit 127).", file=sys.stderr)
    return 127


def is_private_host(host):
    if host in ("localhost", "metadata.google.internal"):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_reserved
            or ip.is_multicast
        )
    except ValueError:
        return False


def check_hosts(target, urls, confirm_private):
    # A hostname that resolves to a private/loopback/link-local address is
    # private even though it is not an IP literal; resolve it once.
    try:
        resolved = socket.gethostbyname(target)
        resolved_ip = ipaddress.ip_address(resolved)
        if (resolved_ip.is_private or resolved_ip.is_loopback
                or resolved_ip.is_link_local or resolved_ip.is_reserved):
            if not confirm_private:
                return fail(
                    3,
                    f"target {target!r} resolves to private address "
                    f"{resolved}; refusing without --confirm-private-host",
                )
    except (socket.gaierror, ValueError):
        pass
    for url in urls:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.hostname or "").lower()
        if host != target.lower():
            return fail(3, f"host {host!r} does not match target {target!r}")
        if is_private_host(host) and not confirm_private:
            return fail(
                3,
                f"private/metadata host {host!r} refused without "
                "--confirm-private-host (host must be listed in scope)",
            )
    return None


def select_payload(path, payload_id, token):
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
    except OSError as exc:
        return None, fail(6, f"cannot read payload file: {exc}")
    entries = {}
    current = None
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("# id:"):
            current = stripped[len("# id:"):].strip()
            entries[current] = []
        elif current is not None and stripped and not stripped.startswith("#"):
            entries[current].append(stripped)
    if payload_id:
        if payload_id not in entries:
            return None, fail(6, f"payload id {payload_id!r} not in {path}")
        payload = "\n".join(entries[payload_id])
    else:
        if not entries:
            return None, fail(6, f"no payload entries in {path}")
        payload = "\n".join(next(iter(entries.values())))
    if "__TOKEN__" not in payload:
        return None, fail(6, "payload has no __TOKEN__ placeholder")
    return payload.replace("__TOKEN__", token), None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="authorized hostname")
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--storage-submit", default="",
                        help="account A Playwright storage state "
                             "(required unless --baseline)")
    parser.add_argument("--storage-render", required=True,
                        help="account B Playwright storage state")
    parser.add_argument("--submit-url", default="",
                        help="submit URL (required unless --baseline)")
    parser.add_argument("--render-url", required=True)
    parser.add_argument("--baseline", action="store_true",
                        help="render only, without submitting: record the "
                             "pre-payload baseline for a field")
    parser.add_argument("--field-selector", default="",
                        help="CSS selector for the input field to fill")
    parser.add_argument("--submit-selector", default="",
                        help="CSS selector for the submit button")
    parser.add_argument("--payload-file", required=True)
    parser.add_argument("--payload-id", default="")
    parser.add_argument("--field", default="",
                        help="Stored-field name, recorded in the TSV rows")
    parser.add_argument("--submissions-tsv", default="",
                        help="Append one submissions.tsv row (st.2 artifact)")
    parser.add_argument("--renders-tsv", default="",
                        help="Append one renders.tsv row (st.3 artifact)")
    parser.add_argument("--token", required=True,
                        help="unique run token, e.g. cbbx9f3a1c7d2e "
                             "(cbbx + 10 lowercase hex chars)")
    parser.add_argument("--out", required=True, help="result JSON path")
    parser.add_argument("--rate", type=float, default=2.0,
                        help="requests per second, default 2; 0 rejected")
    parser.add_argument("--max-requests", type=int, default=DEFAULT_REQUESTS)
    parser.add_argument("--confirm-authorized", action="store_true")
    parser.add_argument("--confirm-private-host", action="store_true")
    args = parser.parse_args(argv)

    warn_token_format(args.token)
    if args.rate <= 0:
        return fail(4, "--rate 0 is rejected; use a positive rate")
    if args.max_requests > MAX_REQUESTS:
        return fail(4, f"--max-requests hard cap is {MAX_REQUESTS}")
    if args.max_requests > CONFIRM_THRESHOLD and not args.confirm_authorized:
        return fail(4, ">120 requests requires --confirm-authorized")
    if not args.baseline and not args.storage_submit:
        return fail(6, "--storage-submit is required unless --baseline")
    if not args.baseline and not args.submit_url:
        return fail(6, "--submit-url is required unless --baseline")
    required_files = [args.storage_render, args.payload_file]
    if not args.baseline:
        required_files.append(args.storage_submit)
    for path in required_files:
        if not os.path.isfile(path):
            return fail(6, f"missing input file: {path}")

    host_urls = [args.base_url, args.render_url]
    if not args.baseline:
        host_urls.append(args.submit_url)
    host_err = check_hosts(
        args.target,
        host_urls,
        args.confirm_private_host,
    )
    if host_err is not None:
        return host_err

    payload, err = select_payload(args.payload_file, args.payload_id, args.token)
    if err is not None:
        return err

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return skip_missing_playwright()

    delay = 1.0 / args.rate
    request_count = [0]
    blocked = []
    console_markers = []
    result = {
        "target": args.target,
        "mode": "baseline" if args.baseline else "submit-render",
        "payload_id": "baseline" if args.baseline else args.payload_id,
        "token_id": args.token,
        "submit_url": args.submit_url,
        "render_url": args.render_url,
        "submit_status": None,
        "render_status": None,
        "csp": None,
        "title_before": None,
        "title_after": None,
        "title_changed": False,
        "console_marker": False,
        "executed": False,
        "request_count": 0,
        "blocked": None,
    }

    def on_request(_request):
        request_count[0] += 1

    def on_response(response):
        if response.status == 429:
            blocked.append("429")
        body = ""
        try:
            body = response.text()[:2000]
        except Exception:
            body = ""
        lowered = body.lower()
        if "captcha" in lowered or "too many requests" in lowered:
            blocked.append(f"control:{response.status}")

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                # Submit as account A (skipped in --baseline mode: the
                # baseline records the pre-payload render only).
                if not args.baseline:
                    context_a = browser.new_context(
                        storage_state=args.storage_submit)
                    context_a.on("request", on_request)
                    context_a.on("response", on_response)
                    page_a = context_a.new_page()
                    resp_a = page_a.goto(args.submit_url,
                                         wait_until="domcontentloaded")
                    result["submit_status"] = resp_a.status if resp_a else None
                    time.sleep(delay)
                    if args.field_selector:
                        page_a.fill(args.field_selector, payload)
                        time.sleep(delay)
                        if args.submit_selector:
                            page_a.click(args.submit_selector)
                            time.sleep(delay)
                    context_a.close()

                    if blocked:
                        result["blocked"] = blocked[0]
                        result["request_count"] = request_count[0]
                        return write_result(args.out, result, 5, args)

                # Render as account B (fresh context).
                context_b = browser.new_context(
                    storage_state=args.storage_render)
                context_b.on("request", on_request)
                context_b.on("response", on_response)
                page_b = context_b.new_page()
                page_b.on("console", lambda msg: console_markers.append(msg.text)
                          if args.token in msg.text else None)
                resp_b = page_b.goto(args.render_url,
                                     wait_until="domcontentloaded")
                result["render_status"] = resp_b.status if resp_b else None
                result["csp"] = (resp_b.headers.get("content-security-policy")
                             if resp_b else None)
                result["title_before"] = page_b.title()
                time.sleep(delay)
                # Re-read the title after scripts have had a chance to run.
                page_b.wait_for_timeout(2000)
                result["title_after"] = page_b.title()
                result["title_changed"] = args.token in (result["title_after"] or "")
                result["console_marker"] = any(
                    args.token in text for text in console_markers)
                result["executed"] = bool(
                    result["title_changed"] or result["console_marker"])
                context_b.close()
            finally:
                browser.close()
    except Exception as exc:  # Playwright / Chromium failure
        # A missing Chromium executable is a skip (exit 127), like a missing
        # Playwright install — not a probe failure.
        if ("Executable doesn't exist" in str(exc)
                or "playwright install" in str(exc)):
            return skip_missing_playwright()
        return fail(2, f"browser run failed: {exc}")

    if blocked:
        result["blocked"] = blocked[0]
        result["request_count"] = request_count[0]
        return write_result(args.out, result, 5, args)

    result["request_count"] = request_count[0]
    if result["request_count"] > args.max_requests:
        return fail(4, "request count exceeded --max-requests")
    code = write_result(args.out, result, 0, args)
    print(f"executed={str(result['executed']).lower()} "
          f"requests={result['request_count']}")
    return code


def _yesno(value):
    return "yes" if value else "no"


def _append_row(path, header, row):
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    new_file = not os.path.exists(path)
    with open(path, "a", encoding="utf-8") as handle:
        if new_file:
            handle.write(header + "\n")
        handle.write(row + "\n")
    os.chmod(path, 0o600)


def write_result(out_path, result, code, args=None):
    parent = os.path.dirname(os.path.abspath(out_path))
    os.makedirs(parent, exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.chmod(out_path, 0o600)
    if args is not None:
        # st.2 artifact: one submissions.tsv row per invocation, except in
        # --baseline mode (nothing was submitted).
        if args.submissions_tsv and not args.baseline:
            stored = _yesno(result.get("submit_status") is not None
                            and result["submit_status"] < 400)
            _append_row(args.submissions_tsv,
                        "payload_id\tfield\tsubmit_path\tsubmit_status\tstored\ttoken_id",
                        "\t".join([str(result.get("payload_id") or ""),
                                    args.field or "",
                                    str(result.get("submit_url") or ""),
                                    str(result.get("submit_status")),
                                    stored,
                                    str(result.get("token_id") or "")]))
        # st.3 artifact: one renders.tsv row per invocation, once the
        # render happened. Booleans are yes/no, matching the st.3 awk.
        if args.renders_tsv and result.get("render_status") is not None:
            csp = (result.get("csp") or "").replace("\t", " ").replace("\n", " ")
            _append_row(args.renders_tsv,
                        "payload_id\tfield\trender_path\tviewer\trender_status\tcsp\ttitle_changed\tconsole_marker\texecuted",
                        "\t".join([str(result.get("payload_id") or ""),
                                    args.field or "",
                                    str(result.get("render_url") or ""),
                                    "account-B",
                                    str(result.get("render_status")),
                                    csp,
                                    _yesno(result.get("title_changed")),
                                    _yesno(result.get("console_marker")),
                                    _yesno(result.get("executed"))]))
    return code


if __name__ == "__main__":
    sys.exit(main())
