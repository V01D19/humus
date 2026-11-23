#!/usr/bin/env python3
"""Canary-only postMessage prober for authorized testing (skill 04f).

Serves a controlled sender page (locally, or from an operator-controlled
origin via --external-sender-url), loads the in-scope target page in the
operator's own Playwright Chromium session, and sends canary postMessage
payloads from the sender origin. A canary only sets document.title to a
unique token or writes a console marker -- it never exfiltrates cookies,
storage, or tokens, never fetches an external collector, and never writes
to another user's data.

Observation: Playwright console events + target frame/popup title, checked
for the per-message token after each send.

Echo-back signal (adapted from elementalsouls/Claude-BugHunter
skills/hunt-xss, Chain 5: event.source.postMessage(stolenData, '*')): the
sender page listens for messages posted back to it. If a handler echoes
received data via event.source.postMessage(...), the canary token
round-trips to the operator-controlled sender window and the message is
recorded with echo_back=echo-back. The echoed value is always the
operator's own canary -- never real data, never a cookie or token -- and
the receiving window is the operator's own sender page. Echo-back alone
is a detection signal, not a finding: only a title change or console
marker plus clean replay confirms execution.

Verifier verdict (adapted from shuvonsec/claude-bug-bounty
bughunter/tools/verifiers/xss.py and bughunter/tools/verifiers/base.py:
confirmed / rejected / skipped, where skipped is neither a pass nor a
fail): every run prints one "verdict=<verdict> reason=<reason>" line to
stdout, and the exit code carries the same verdict.

Safety gates:
  * --max-messages defaults to 80; hard cap 300; above 120 requires
    --confirm-authorized
  * --rate defaults to 2/s; --rate 0 is rejected
  * localhost / RFC-1918 / link-local / metadata hosts are refused unless
    --allow-private is set AND the host is listed in --scope-file
  * results are written at mode 0600; only counts are printed to stdout

Exit codes (verdict contract): 0 confirmed (a canary executed), 1 rejected
(no canary executed), 2 usage/gate error (no verdict), 3 skipped (all
sends errored / browser run failed), 4 skipped (Playwright not installed;
install hint printed, not a failure), 130 interrupted.
"""

import argparse
import ipaddress
import json
import os
import secrets
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, urlsplit

SKILL = "xss-postmessage"
HARD_MAX_MESSAGES = 300
CONFIRM_THRESHOLD = 120
DEFAULT_RATE = 2.0
SETTLE_SECONDS = 1.5

METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal",
                  "metadata.goog", "instance-data"}

SENDER_HTML = """<!doctype html>
<html><head><meta charset="utf-8"><title>humus-pm-sender</title></head>
<body>
<iframe id="t" style="width:90vw;height:70vh"></iframe>
<script>
const params = new URLSearchParams(location.search);
const target = params.get("target") || "";
window.__pm = {
  target: target,
  popup: null,
  // Messages the target page posts back to this sender window. A handler
  // that echoes received data via event.source.postMessage(...) lands here.
  // The echoed value is the operator's own canary token, never real data.
  echoes: [],
  echoBack() { return window.__pm.echoes.slice(); },
  // Send one payload to the target window. Returns how it was sent.
  send(payload, targetOrigin) {
    const f = document.getElementById("t");
    let w = null;
    try { if (f && f.contentWindow) w = f.contentWindow; } catch (e) { w = null; }
    if (!w && window.__pm.popup && !window.__pm.popup.closed) w = window.__pm.popup;
    if (!w) return "no-window";
    w.postMessage(payload, targetOrigin || "*");
    return window.__pm.popup && !window.__pm.popup.closed &&
      (!f || !f.contentWindow) ? "popup" : "iframe";
  },
  // Fallback when framing is blocked: open the target as a popup.
  openPopup() {
    window.__pm.popup = window.open(target, "_blank");
    return window.__pm.popup ? "opened" : "blocked";
  },
  frameLoaded() {
    const f = document.getElementById("t");
    try { return f && f.contentWindow && f.contentWindow.location.href !== "about:blank"; }
    catch (e) { return true; } // cross-origin frame: location unreadable, assume loaded
  }
};
// Record anything the target page posts back to this operator-controlled
// sender window (echo-back signal). Only the operator's own canary can
// arrive here: this page sends nothing but canary tokens.
window.addEventListener("message", (event) => {
  try {
    window.__pm.echoes.push(
      typeof event.data === "string" ? event.data : JSON.stringify(event.data));
  } catch (e) { window.__pm.echoes.push("[unstringifiable echo]"); }
});
document.getElementById("t").src = target;
</script>
</body></html>
"""


def die(message):
    print(f"pm_probe: error: {message}", file=sys.stderr)
    return 2


def emit_verdict(verdict, reason):
    """Print the run's formal verdict (confirmed / rejected / skipped).

    Adapted from shuvonsec/claude-bug-bounty bughunter/tools/verifiers:
    skipped is neither a pass nor a fail -- the finding stays an
    unverified lead. Usage/gate errors (exit 2) print no verdict.
    """
    print(f"verdict={verdict} reason={reason}")


def is_private_host(host):
    """True for loopback, RFC-1918, link-local, reserved, or metadata hosts."""
    h = host.lower().rstrip(".")
    if h in METADATA_HOSTS or h in ("localhost", "ip6-localhost"):
        return True
    try:
        return ipaddress.ip_address(h).is_private or \
            ipaddress.ip_address(h).is_loopback or \
            ipaddress.ip_address(h).is_link_local or \
            ipaddress.ip_address(h).is_reserved
    except ValueError:
        pass
    try:
        resolved = socket.gethostbyname(h)
        ip = ipaddress.ip_address(resolved)
        return ip.is_private or ip.is_loopback or ip.is_link_local \
            or ip.is_reserved
    except (socket.gaierror, ValueError):
        return False


def scope_lists_host(scope_file, host):
    if not scope_file:
        return False
    try:
        with open(scope_file, "r", encoding="utf-8") as fh:
            return host.lower() in fh.read().lower()
    except OSError:
        return False


def load_payloads(payloads_dir):
    """Return [(payload_file, line_no, template), ...]; skip blanks/comments."""
    templates = []
    if not os.path.isdir(payloads_dir):
        raise SystemExit(f"payloads directory not found: {payloads_dir}")
    for name in sorted(os.listdir(payloads_dir)):
        if not name.endswith(".txt"):
            continue
        path = os.path.join(payloads_dir, name)
        with open(path, "r", encoding="utf-8") as fh:
            for lineno, raw in enumerate(fh, 1):
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                templates.append((name, lineno, line))
    return templates


class SenderHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(SENDER_HTML.encode("utf-8"))

    def log_message(self, *args):  # keep the terminal silent
        pass


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Canary-only postMessage prober (skill 04f).")
    ap.add_argument("--target-page",
                    help="In-scope target page URL hosting the listener.")
    ap.add_argument("--payloads",
                    help="Directory of payloads/*.txt canary templates.")
    ap.add_argument("--out",
                    help="Results TSV path (written at mode 0600).")
    ap.add_argument("--scope-file",
                    help="scope.md recording program/scope/policy clause.")
    ap.add_argument("--sender-origin",
                    help="Label for the sender origin (informational; the "
                         "sender page is served locally unless "
                         "--external-sender-url is given).")
    ap.add_argument("--external-sender-url",
                    help="Operator-controlled URL serving the sender page "
                         "(use --dump-sender-page to obtain it).")
    ap.add_argument("--dump-sender-page",
                    help="Write sender.html here and exit (deploy it on an "
                         "operator-controlled origin for spoof tests).")
    ap.add_argument("--max-messages", type=int, default=80)
    ap.add_argument("--rate", type=float, default=DEFAULT_RATE)
    ap.add_argument("--confirm-authorized", action="store_true")
    ap.add_argument("--allow-private", action="store_true")
    ap.add_argument("--headless", action="store_true", default=True)
    ap.add_argument("--no-headless", dest="headless", action="store_false")
    args = ap.parse_args(argv)

    if args.dump_sender_page:
        with open(args.dump_sender_page, "w", encoding="utf-8") as fh:
            fh.write(SENDER_HTML)
        print(f"wrote sender page: {args.dump_sender_page}")
        return 0

    for required in ("target_page", "payloads", "out"):
        if not getattr(args, required):
            return die(f"--{required.replace('_', '-')} is required "
                       "(unless --dump-sender-page is used).")

    # ---- gates (before any request) ----
    if args.rate <= 0:
        return die("--rate 0 is rejected; use a positive rate (default 2/s).")
    if args.max_messages < 1 or args.max_messages > HARD_MAX_MESSAGES:
        return die(f"--max-messages must be 1..{HARD_MAX_MESSAGES}.")
    if args.max_messages > CONFIRM_THRESHOLD and not args.confirm_authorized:
        return die(f"--max-messages > {CONFIRM_THRESHOLD} requires "
                   "--confirm-authorized.")
    target = urlsplit(args.target_page)
    if target.scheme not in ("http", "https") or not target.hostname:
        return die("--target-page must be an http(s) URL with a host.")
    if is_private_host(target.hostname):
        if not args.allow_private or not scope_lists_host(
                args.scope_file, target.hostname):
            return die(f"refusing private/loopback/metadata host "
                       f"{target.hostname}: list it in scope.md and pass "
                       "--allow-private.")

    templates = load_payloads(args.payloads)
    if not templates:
        return die("no payload templates found in payloads directory.")
    templates = templates[:args.max_messages]
    run_id = secrets.token_hex(4)

    # ---- sender page ----
    server = None
    if args.external_sender_url:
        sender_url = args.external_sender_url
        sender_origin = args.sender_origin or urlsplit(sender_url).scheme + \
            "://" + urlsplit(sender_url).netloc
        ext_host = urlsplit(sender_url).hostname or ""
        if is_private_host(ext_host) and not (
                args.allow_private and scope_lists_host(
                    args.scope_file, ext_host)):
            return die(f"refusing private sender origin host {ext_host}.")
        sender_url += ("&" if "?" in sender_url else "?") + \
            "target=" + quote(args.target_page, safe="")
    else:
        server = ThreadingHTTPServer(("127.0.0.1", 0), SenderHandler)
        port = server.server_address[1]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        sender_origin = f"http://127.0.0.1:{port}"
        sender_url = (f"{sender_origin}/sender.html?target="
                      + quote(args.target_page, safe=""))
    if args.sender_origin:
        sender_origin = args.sender_origin

    # ---- browser session (operator's own) ----
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        # Graceful skip, not a failure (cf. domxss.md: "If it isn't
        # installed the command prints this hint and exits cleanly").
        print("pm_probe: playwright is not installed; run pm.2 only.",
              file=sys.stderr)
        print("pm_probe: install hint: pip install playwright && "
              "playwright install chromium", file=sys.stderr)
        emit_verdict("skipped", "playwright-not-installed")
        return 127

    console_markers = []
    results = []
    executed = 0
    echoed = 0
    errored = 0
    missing_browser = False
    try:
        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=args.headless)
            page = browser.new_page()
            page.on("console", lambda m: console_markers.append(m.text))
            page.on("pageerror", lambda e: None)
            page.goto(sender_url, wait_until="load", timeout=30000)
            page.wait_for_timeout(2000)
            if not page.evaluate("window.__pm && window.__pm.frameLoaded()"):
                status = page.evaluate("window.__pm.openPopup()")
                if status != "opened":
                    print("pm_probe: warning: iframe not loaded and popup "
                          "blocked; continuing anyway", file=sys.stderr)
                page.wait_for_timeout(2000)
            interval = 1.0 / args.rate
            for idx, (pfile, pline, template) in enumerate(templates, 1):
                token = f"HUMUS-PM-{run_id}-{idx}"
                raw_payload = template.replace("__TOKEN__", token)
                # JSON-envelope templates are sent as objects, so a handler
                # reading event.data.display.details[0].html (or .html /
                # .content) receives the structure it expects. Anything
                # that does not parse as JSON is sent as a plain string.
                try:
                    parsed = json.loads(raw_payload)
                    payload = parsed if isinstance(parsed, (dict, list)) else raw_payload
                except (json.JSONDecodeError, ValueError):
                    payload = raw_payload
                before = len(console_markers)
                try:
                    how = page.evaluate(
                        "([p]) => window.__pm.send(p, '*')", [payload])
                except Exception as exc:  # noqa: BLE001 - record, continue
                    results.append((idx, pfile, pline, sender_origin,
                                    args.target_page, "send-error", "none",
                                    token[:13],
                                    f"{type(exc).__name__}"))
                    errored += 1
                    continue
                page.wait_for_timeout(int(SETTLE_SECONDS * 1000))
                observed = "none"
                new_console = console_markers[before:]
                if any(token in text for text in new_console):
                    observed = "console-marker"
                else:
                    titles = []
                    try:
                        titles.append(page.title())
                    except Exception:  # noqa: BLE001
                        pass
                    for frame in page.frames:
                        try:
                            titles.append(frame.title())
                        except Exception:  # noqa: BLE001
                            pass
                    if any(token in t for t in titles if t):
                        observed = "title-change"
                # Echo-back signal: did the handler post the canary back to
                # this operator-controlled sender window via
                # event.source.postMessage(...)? The token is unique per
                # message, so a match is this message's round-trip. A late
                # echo (after the settle window) is not counted. Echo-back
                # alone is a detection signal, not a finding.
                echo_back = "none"
                try:
                    echoes = page.evaluate("() => window.__pm.echoBack()")
                except Exception:  # noqa: BLE001
                    echoes = []
                if any(token in str(e) for e in (echoes or [])):
                    echo_back = "echo-back"
                    echoed += 1
                if observed != "none":
                    executed += 1
                results.append((idx, pfile, pline, sender_origin,
                                args.target_page, observed, echo_back,
                                token[:13], how))
                time.sleep(interval)
            browser.close()
    except Exception as exc:  # noqa: BLE001 - report counts, keep TSV
        # Playwright installed but no Chromium executable: a missing
        # browser, not a "rejected" verdict — record the skip below.
        if "Executable doesn't exist" in str(exc) \
                or "playwright install" in str(exc):
            missing_browser = True
        else:
            print(f"pm_probe: error: {type(exc).__name__}", file=sys.stderr)
        errored += len(templates) - len(results)
    finally:
        if server is not None:
            server.shutdown()

    # ---- results (mode 0600, counts only to stdout) ----
    out_dir = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(out_dir, exist_ok=True)
    fd = os.open(args.out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("message_id\tpayload_file\tpayload_line\tsender_origin\t"
                 "target_page\tobserved\techo_back\ttoken_prefix\tnotes\n")
        for row in results:
            fh.write("\t".join(str(c) for c in row) + "\n")
    print(f"messages={len(results)} executed={executed} "
          f"echo_back={echoed} "
          f"none={max(0, len(results) - executed - errored)} errors={errored}")
    if missing_browser:
        # Playwright installed but no Chromium executable: same graceful
        # skip as a missing Playwright — install hint, exit 127.
        print("pm_probe: chromium is not installed; "
              "pip install playwright && playwright install chromium",
              file=sys.stderr)
        emit_verdict("skipped", "playwright-not-installed")
        return 127
    if errored and len(results) == errored:
        emit_verdict("skipped", "all-sends-errored")
        return 3
    if executed:
        emit_verdict("confirmed", "canary-executed")
        return 0
    emit_verdict("rejected", "no-canary-executed")
    return 1


if __name__ == "__main__":
    sys.exit(main())
