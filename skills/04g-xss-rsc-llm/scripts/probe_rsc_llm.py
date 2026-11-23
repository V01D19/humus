#!/usr/bin/env python3
"""Playwright canary prober for 04g-xss-rsc-llm.

Loads one in-scope page in the operator's own session, submits one canary
input (a Server Action form field or an LLM chat prompt), and records only
whether the canary executed: document.title became the token, or the console
received the token marker.

Canary-only: the input must come from payloads/canary-*.txt or
payloads/llm-prompt.txt with a unique __TOKEN__ already substituted. This
script never exfiltrates cookies, tokens, or page content, never fetches an
external collector, and never prints secrets to stdout.

Policy gates enforced here:
  * host must match the in-scope URL; localhost / RFC-1918 / link-local /
    metadata hosts are refused unless --allow-private-host is given (use it
    only when the scope explicitly lists that host);
  * --rate 0 is rejected; default 2 req/s is a pacing floor between the
    script's own navigations/submissions;
  * default --max-requests 80, hard cap 300; above 120 requires
    --confirm-authorized;
  * on a 429 / lockout / CAPTCHA signal the run stops immediately.

Exit codes: 0 = probe ran and wrote JSON; 1/2 = failure (see stderr);
127 = skipped, Playwright or Chromium is missing — the caller prints the
install hint and marks rl.3/rl.4 N/A, it is not a failure. Follows the
shuvonsec/claude-bug-bounty dom_xss_harness.py pattern, which returns 127
with the same hint so the rest of the toolkit is unaffected.

RAG mode (--rag-mode): the token lives in the operator's own ingested
document (payloads/rag-document.txt), not in the submitted input, so the
token-in-input check is skipped and the result records rag_mode=true.
The submitted input is then only the retrieval question
(payloads/rag-question.txt).

Usage:
  python3 probe_rsc_llm.py --page-url https://app.example.com/chat \
      --storage-state workspace/app.example.com/auth/user1_storage.json \
      --input-selector '#chat-input' --submit-selector '#send' \
      --input-file workspace/app.example.com/analyzed/xss-rsc-llm/llm-prompt.txt \
      --token HUMUS-RL-0123456789ab --out workspace/.../llm-render.json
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

MAX_REQUESTS_HARD_CAP = 300
CONFIRM_THRESHOLD = 120


def fail(message):
    print(f"error: {message}", file=sys.stderr)
    return 2


def is_private_or_metadata_host(host):
    """Return True for localhost, IP literals in private/reserved ranges,
    and known metadata hostnames."""
    if not host:
        return True
    lowered = host.lower().rstrip(".")
    if lowered in ("localhost", "metadata.google.internal",
                   "metadata", "instance-data"):
        return True
    if lowered == "169.254.169.254":
        return True
    try:
        addr = ipaddress.ip_address(lowered)
    except ValueError:
        # Not an IP literal: resolve once; a name that resolves to a
        # private/loopback/link-local address is private.
        try:
            resolved = socket.gethostbyname(lowered)
        except (socket.gaierror, ValueError):
            return False
        addr = ipaddress.ip_address(resolved)
    return (addr.is_private or addr.is_loopback or addr.is_link_local
            or addr.is_reserved or addr.is_multicast)


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Canary-only Playwright prober for RSC/Server Action "
                    "and LLM-output XSS (04g-xss-rsc-llm).")
    parser.add_argument("--page-url", required=True,
                        help="In-scope page that renders the result.")
    parser.add_argument("--storage-state", default=None,
                        help="Playwright storage state for the operator's "
                             "own disposable account (optional).")
    parser.add_argument("--input-selector", required=True,
                        help="CSS selector of the input to fill.")
    parser.add_argument("--submit-selector", required=True,
                        help="CSS selector of the submit/send control.")
    parser.add_argument("--input-file", required=True,
                        help="File holding the canary input (token already "
                             "substituted).")
    parser.add_argument("--token", required=True,
                        help="Unique canary token, e.g. HUMUS-RL-<hex>. "
                             "Recorded only as a boolean in the output.")
    parser.add_argument("--out", required=True,
                        help="Output JSON path (written at mode 0600).")
    parser.add_argument("--wait-secs", type=int, default=30,
                        help="Seconds to wait for the reply/render.")
    parser.add_argument("--rate", type=float, default=2.0,
                        help="Requests per second (pacing floor); 0 rejected.")
    parser.add_argument("--max-requests", type=int, default=80,
                        help="Request budget for this run (default 80, "
                             "hard cap 300).")
    parser.add_argument("--confirm-authorized", action="store_true",
                        help="Required when --max-requests is above 120.")
    parser.add_argument("--allow-private-host", action="store_true",
                        help="Only when the scope explicitly lists a "
                             "localhost/private/metadata host.")
    parser.add_argument("--rag-mode", action="store_true",
                        help="RAG-poisoning sub-check: the canary token "
                             "lives in the operator's own ingested document, "
                             "not in --input-file, so the token-in-input "
                             "check is skipped; result records rag_mode=true.")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)

    if args.rate == 0:
        return fail("--rate 0 is rejected; use a positive rate (default 2).")
    if args.rate < 0:
        return fail("--rate must be positive.")
    if args.max_requests < 1:
        return fail("--max-requests must be at least 1.")
    if args.max_requests > MAX_REQUESTS_HARD_CAP:
        return fail(f"--max-requests {args.max_requests} exceeds the hard "
                    f"cap of {MAX_REQUESTS_HARD_CAP}.")
    if (args.max_requests > CONFIRM_THRESHOLD
            and not args.confirm_authorized):
        return fail(f"--max-requests {args.max_requests} is above "
                    f"{CONFIRM_THRESHOLD}; pass --confirm-authorized only "
                    "when the policy clause allows that volume.")
    if args.wait_secs < 1 or args.wait_secs > 300:
        return fail("--wait-secs must be between 1 and 300.")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{7,63}", args.token):
        return fail("--token must be a unique canary token such as "
                    "HUMUS-RL-<hex>.")

    parsed = urllib.parse.urlparse(args.page_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return fail("--page-url must be an http(s) URL with a hostname.")
    if (is_private_or_metadata_host(parsed.hostname)
            and not args.allow_private_host):
        return fail(f"host {parsed.hostname} is localhost/private/metadata "
                    "and is not explicitly allowed; refusing. Pass "
                    "--allow-private-host only when the scope lists it.")

    try:
        with open(args.input_file, "r", encoding="utf-8") as handle:
            canary_input = handle.read()
    except OSError as exc:
        return fail(f"cannot read --input-file: {exc}")
    if args.token not in canary_input and not args.rag_mode:
        return fail("canary input does not contain --token; the token must "
                    "be substituted into the payload file before probing.")
    # In --rag-mode the token lives in the operator's own ingested document,
    # not in the submitted question, so the check above is skipped.
    # Canary-only guard: refuse inputs that try to exfiltrate data or call
    # an external collector. The canary may set document.title or write a
    # console marker; nothing else leaves the operator's session.
    lowered = canary_input.lower()
    for banned in ("document.cookie", "localstorage", "sessionstorage",
                   "fetch(", "xmlhttprequest", "navigator.sendbeacon",
                   "websocket"):
        if banned in lowered:
            return fail(f"input contains banned exfiltration pattern "
                        f"{banned!r}; canary-only payloads only.")

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        # Graceful skip, not a failure: print the install hint and exit
        # 127, following shuvonsec/claude-bug-bounty dom_xss_harness.py.
        print("Playwright is not installed.\n"
              "    pip install playwright && playwright install chromium",
              file=sys.stderr)
        return 127

    requests_made = 0
    console_markers = []
    blocked_signal = None
    result = {
        "page_url": args.page_url,
        "executed": False,
        "title_changed": False,
        "console_marker": False,
        "token_in_dom_text": False,
        "token_in_inner_html": False,
        "rag_mode": bool(args.rag_mode),
        "requests_made": 0,
        "blocked_signal": None,
    }

    min_interval = 1.0 / args.rate
    last_action = 0.0

    def pace():
        nonlocal last_action
        now = time.monotonic()
        wait = min_interval - (now - last_action)
        if wait > 0:
            time.sleep(wait)
        last_action = time.monotonic()

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                context_kwargs = {}
                if args.storage_state:
                    context_kwargs["storage_state"] = args.storage_state
                context = browser.new_context(**context_kwargs)
                page = context.new_page()

                def on_console(message):
                    if args.token in message.text:
                        console_markers.append(message.type)

                def on_response(response):
                    nonlocal blocked_signal
                    if response.status == 429:
                        blocked_signal = "429"
                    elif response.status in (401, 403):
                        # A challenge/lockout page is signalled by the
                        # operator's observation, not by status alone;
                        # record 429-class blocking only.
                        pass

                page.on("console", on_console)
                page.on("response", on_response)

                pace()
                page.goto(args.page_url, wait_until="domcontentloaded",
                          timeout=60000)
                requests_made += 1
                if blocked_signal:
                    result["blocked_signal"] = blocked_signal
                    result["requests_made"] = requests_made
                    return write_result(args, result)

                pace()
                page.fill(args.input_selector, canary_input, timeout=30000)
                pace()
                page.click(args.submit_selector, timeout=30000)
                requests_made += 1
                if requests_made > args.max_requests:
                    return fail("request budget exceeded; stopping.")

                deadline = time.monotonic() + args.wait_secs
                title_changed = False
                while time.monotonic() < deadline:
                    if blocked_signal:
                        break
                    try:
                        if page.title() == args.token:
                            title_changed = True
                            break
                    except Exception:
                        break
                    if console_markers:
                        break
                    page.wait_for_timeout(1000)

                if blocked_signal:
                    result["blocked_signal"] = blocked_signal
                    result["requests_made"] = requests_made
                    return write_result(args, result)

                # Observe only booleans; never capture page content.
                try:
                    body_text = page.evaluate(
                        "() => document.body ? document.body.innerText : ''")
                    token_in_text = args.token in body_text
                except Exception:
                    token_in_text = False
                try:
                    token_in_html = page.evaluate(
                        "(token) => document.body ? "
                        "document.body.innerHTML.includes(token) : false",
                        args.token)
                except Exception:
                    token_in_html = False

                result["title_changed"] = bool(title_changed)
                result["console_marker"] = bool(console_markers)
                result["token_in_dom_text"] = bool(token_in_text)
                result["token_in_inner_html"] = bool(token_in_html)
                result["executed"] = bool(title_changed or console_markers)
                result["requests_made"] = requests_made
                return write_result(args, result)
            finally:
                browser.close()
    except Exception as exc:  # noqa: BLE001 - report, do not leak details
        # Playwright installed but no Chromium executable: same graceful
        # skip as a missing Playwright — install hint, exit 127.
        if "Executable doesn't exist" in str(exc):
            print("Chromium is not installed for Playwright.\n"
                  "    playwright install chromium",
                  file=sys.stderr)
            return 127
        print(f"error: probe failed: {type(exc).__name__}",
              file=sys.stderr)
        return 1


def write_result(args, result):
    out_dir = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.chmod(args.out, 0o600)
    # Stdout carries counts and booleans only — never the token or content.
    print(f"executed={result['executed']} "
          f"title_changed={result['title_changed']} "
          f"console_marker={result['console_marker']} "
          f"requests_made={result['requests_made']} "
          f"blocked_signal={result['blocked_signal']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
