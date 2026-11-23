#!/usr/bin/env python3
"""Pre-flight login probe for authorized bug bounty / pentest targets.

Sends exactly one obviously-wrong login and reports the shape of the exchange:
scheme (form/json/basic), field names, hidden fields, failure phrases, and whether
the login page references client-side crypto. Values are never reported.

    python3 probe_login.py --url http://target/login --out probe/login-probe.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlparse

try:
    import requests
except ImportError:  # pragma: no cover
    sys.exit("ERROR: python3-requests is required")

SKILL = "auth-bypass"
FAIL_WORDS = (
    "invalid credentials",
    "invalid username",
    "invalid password",
    "incorrect password",
    "wrong password",
    "login failed",
    "authentication failed",
    "bad credentials",
    "access denied",
    "unauthorized",
    "user not found",
    "try again",
)
CRYPTO_HINTS = (
    "cryptojs",
    "jsencrypt",
    "forge.md",
    "sjcl",
    "subtlecrypto",
    "crypto.subtle",
    "md5(",
    "sha256(",
    "btoa(",
)
CSRF_NAMES = {
    "csrf_token",
    "_csrf",
    "csrfmiddlewaretoken",
    "authenticity_token",
    "__requestverificationtoken",
    "_token",
    "nonce",
}
INTERESTING_INPUT_TYPES = {"text", "email", "password", "hidden", "submit", "tel"}


class FormParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self.forms.append(
                {
                    "action": a.get("action", ""),
                    "method": (a.get("method") or "get").lower(),
                    "fields": [],
                }
            )
            return
        if not self.forms:
            return
        if tag == "input":
            itype = (a.get("type") or "text").lower()
            if itype in INTERESTING_INPUT_TYPES:
                self.forms[-1]["fields"].append(
                    {
                        "name": a.get("name", ""),
                        "type": itype,
                        "id": a.get("id", ""),
                        "value": a.get("value", ""),
                    }
                )
        elif tag in ("textarea", "select"):
            self.forms[-1]["fields"].append(
                {"name": a.get("name", ""), "type": tag, "id": a.get("id", "")}
            )


class ScriptParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.srcs: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag != "script":
            return
        a = {k.lower(): (v or "") for k, v in attrs}
        if a.get("src"):
            self.srcs.append(a["src"])


def pick_form(forms: list[dict]) -> dict | None:
    scored = []
    for form in forms:
        names = {f["name"].lower() for f in form["fields"]}
        has_user = any(n in names for n in ("username", "user", "email", "login", "uname"))
        has_pass = any(n in names for n in ("password", "pass", "passwd", "pwd"))
        scored.append((has_user + has_pass, form))
    scored.sort(key=lambda item: item[0], reverse=True)
    if scored and scored[0][0] >= 1:
        return scored[0][1]
    return forms[0] if forms else None


def guess_field(fields: list[dict], candidates: tuple[str, ...], fallback: str) -> str:
    for field in fields:
        if field["type"] == "hidden":
            continue
        name = field["name"].lower()
        if name in candidates:
            return field["name"]
    return fallback


def body_flags(text: str) -> tuple[list[str], bool]:
    low = text.lower()
    hits = [word for word in FAIL_WORDS if word in low]
    return hits, any(hint in low for hint in CRYPTO_HINTS)


def is_login_location(location: str) -> bool:
    low = (location or "").lower()
    return any(token in low for token in ("login", "signin", "sign-in", "auth", "error"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="login page or login endpoint in scope")
    parser.add_argument("--mode", choices=("auto", "form", "json", "basic"), default="auto")
    parser.add_argument("--user-field", default="", help="override the username field name")
    parser.add_argument("--pass-field", default="", help="override the password field name")
    parser.add_argument("--extra", action="append", default=[], metavar="KEY=VALUE")
    parser.add_argument("--csrf-url", default="", help="page to fetch for a CSRF token")
    parser.add_argument("--csrf-field", default="", help="CSRF field name; auto-detected if empty")
    parser.add_argument("--probe-user", default="__authbypass_user__")
    parser.add_argument("--probe-pass", default="__authbypass_Pa55__")
    parser.add_argument("--out", default="", help="JSON summary path")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--insecure", action="store_true", help="skip TLS verification")
    parser.add_argument("--body-preview", type=int, default=0, help="chars of body to include (default 0)")
    args = parser.parse_args()

    if not re.match(r"^https?://", args.url):
        sys.exit("ERROR: --url must be http(s)")
    if args.insecure:
        requests.packages.urllib3.disable_warnings()  # type: ignore[attr-defined]

    session = requests.Session()
    headers = {
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Authorized-Auth-Test",
        "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
    }
    verify = not args.insecure
    summary: dict = {
        "skill": SKILL,
        "url": args.url,
        "mode": args.mode,
        "status": None,
        "basic_auth": False,
        "www_authenticate": False,
        "form_action": "",
        "form_method": "",
        "field_names": [],
        "hidden_fields": [],
        "csrf_fields": [],
        "password_field": "",
        "encrypted_body": False,
        "failure_phrases": [],
        "redirect_on_success": False,
        "location_present": False,
        "location_is_login": None,
        "content_type": "",
        "body_bytes": 0,
        "body_sha256_12": "",
        "notes": [],
    }

    try:
        page = session.get(args.url, headers=headers, timeout=args.timeout, verify=verify)
    except requests.RequestException as exc:
        print(f"[{SKILL}] ERROR: cannot reach {args.url}: {exc.__class__.__name__}", file=sys.stderr)
        return 2

    summary["status"] = page.status_code
    summary["content_type"] = page.headers.get("Content-Type", "")
    if page.status_code == 401 and "www-authenticate" in {k.lower() for k in page.headers}:
        summary["basic_auth"] = True
        summary["www_authenticate"] = True

    form_parser = FormParser()
    form_parser.feed(page.text or "")
    form = pick_form(form_parser.forms)
    fields: list[dict] = []
    post_url = args.url
    if form:
        post_url = urljoin(args.url, form["action"]) if form["action"] else args.url
        fields = form["fields"]
        summary["form_action"] = post_url
        summary["form_method"] = form["method"]
        summary["field_names"] = [f["name"] for f in fields if f["name"]]
        summary["hidden_fields"] = [f["name"] for f in fields if f["name"] and f["type"] == "hidden"]
        summary["csrf_fields"] = [
            f["name"] for f in fields if f["name"] and f["name"].lower() in CSRF_NAMES
        ]

    new_failure, crypto_hint = body_flags(page.text or "")
    summary["failure_phrases"] = new_failure

    hints = (page.text or "").lower()
    scripts_scanned = 0
    script_parser = ScriptParser()
    script_parser.feed(page.text or "")
    page_host = urlparse(args.url).netloc
    for src in script_parser.srcs:
        if scripts_scanned >= 3:
            break
        absolute = urljoin(args.url, src)
        if urlparse(absolute).netloc != page_host:
            continue
        try:
            script = session.get(absolute, headers=headers, timeout=args.timeout, verify=verify)
        except requests.RequestException:
            continue
        if not script.content or len(script.content) > 200_000:
            continue
        hints += "\n" + (script.text or "").lower()
        scripts_scanned += 1
    summary["scripts_scanned"] = scripts_scanned
    crypto_hint = crypto_hint or any(hint in hints for hint in CRYPTO_HINTS)
    summary["encrypted_body"] = bool(
        crypto_hint and any(f["type"] == "password" for f in fields)
    )

    user_field = args.user_field or guess_field(
        fields, ("username", "user", "email", "login", "uname"), "username"
    )
    pass_field = args.pass_field or guess_field(
        fields, ("password", "pass", "passwd", "pwd"), "password"
    )
    summary["password_field"] = pass_field

    mode = args.mode
    if mode == "auto":
        mode = "basic" if summary["basic_auth"] else "form"
    summary["mode"] = mode

    data: dict[str, str] = {}
    for pair in args.extra:
        if "=" not in pair:
            sys.exit("ERROR: --extra expects KEY=VALUE")
        key, value = pair.split("=", 1)
        data[key] = value

    if mode == "basic":
        import base64

        token = base64.b64encode(f"{args.probe_user}:{args.probe_pass}".encode()).decode()
        req_headers = dict(headers)
        req_headers["Authorization"] = f"Basic {token}"
        try:
            response = session.get(
                args.url, headers=req_headers, timeout=args.timeout, verify=verify,
                allow_redirects=False,
            )
        except requests.RequestException as exc:
            print(f"[{SKILL}] ERROR: basic probe failed: {exc.__class__.__name__}", file=sys.stderr)
            return 2
    elif mode == "json":
        payload = dict(data)
        payload[user_field] = args.probe_user
        payload[pass_field] = args.probe_pass
        try:
            response = session.post(
                post_url, json=payload, headers=headers, timeout=args.timeout,
                verify=verify, allow_redirects=False,
            )
        except requests.RequestException as exc:
            print(f"[{SKILL}] ERROR: json probe failed: {exc.__class__.__name__}", file=sys.stderr)
            return 2
    else:
        payload = dict(data)
        if args.csrf_url or summary["csrf_fields"]:
            csrf_url = args.csrf_url or args.url
            csrf_field = args.csrf_field or (
                summary["csrf_fields"][0] if summary["csrf_fields"] else "csrf_token"
            )
            try:
                csrf_page = session.get(csrf_url, headers=headers, timeout=args.timeout, verify=verify)
                token_parser = FormParser()
                token_parser.feed(csrf_page.text or "")
                for candidate in token_parser.forms:
                    for field in candidate["fields"]:
                        if field["name"] == csrf_field and field.get("value"):
                            payload[csrf_field] = field["value"]
            except requests.RequestException:
                summary["notes"].append("csrf fetch failed")
        payload[user_field] = args.probe_user
        payload[pass_field] = args.probe_pass
        try:
            response = session.post(
                post_url, data=payload, headers=headers, timeout=args.timeout,
                verify=verify, allow_redirects=False,
            )
        except requests.RequestException as exc:
            print(f"[{SKILL}] ERROR: form probe failed: {exc.__class__.__name__}", file=sys.stderr)
            return 2

    text = response.text or ""
    summary["status"] = response.status_code
    summary["content_type"] = response.headers.get("Content-Type", "")
    summary["body_bytes"] = len(response.content or b"")
    summary["body_sha256_12"] = hashlib.sha256(response.content or b"").hexdigest()[:12]
    location = response.headers.get("Location", "")
    summary["location_present"] = bool(location)
    summary["location_is_login"] = is_login_location(location) if location else None
    summary["redirect_on_success"] = (
        response.status_code in (301, 302, 303, 307, 308)
        and bool(location)
        and not is_login_location(location)
    )
    failure_hits, _ = body_flags(text)
    summary["failure_phrases"] = failure_hits

    if args.body_preview > 0:
        preview = re.sub(r"[A-Za-z0-9_\-\.]{24,}", "<redacted>", text[: args.body_preview])
        summary["body_preview"] = preview

    rendered = json.dumps(summary, indent=2, sort_keys=True)
    if args.out:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered + "\n", encoding="utf-8")
        print(f"[{SKILL}] probe written: {out} mode={summary['mode']} status={summary['status']} "
              f"basic={summary['basic_auth']} csrf={len(summary['csrf_fields'])} "
              f"redirect_success={summary['redirect_on_success']}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
