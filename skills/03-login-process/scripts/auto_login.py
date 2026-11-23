#!/usr/bin/env python3
"""Create a disposable test account on an authorized target and persist the session.

Scope and safety
----------------
* Use only against targets with explicit written authorization that covers test
  account creation. Stop if scope is unclear.
* The script registers a *test* account with a disposable email and a locally
  generated random password. It never accepts real credentials.
* It does not solve, bypass, or outsource CAPTCHAs. If a challenge is detected it
  pauses and asks the operator to solve it in the visible browser window.
* It never prints passwords, cookies, tokens, or verification codes. All
  operational detail goes to ``workspace/<target>/logs/03-login-process.log`` with
  redaction applied. Only short operator notices and a final count line are
  written to the terminal.
* Session material is written only under ``workspace/<target>/auth/`` with mode
  ``0600`` and only after a git-ignore check passes.

Exit codes
----------
0   success
1   unexpected failure
2   Playwright or Chromium unavailable
3   signup page could not be discovered
4   human-verification challenge not completed in time
5   authenticated session could not be established
6   no disposable mailbox could be acquired
7   auth output paths are not git-ignored
130 interrupted
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shlex
import shutil
import string
import subprocess
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Sequence
from urllib.parse import urlsplit

try:
    from playwright.sync_api import Error as PlaywrightError
    from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
    from playwright.sync_api import sync_playwright
except ImportError as exc:  # pragma: no cover - depends on local install
    print(
        "ERROR: Python Playwright is not installed. Install it explicitly with "
        "`python3 -m pip install playwright` and `python3 -m playwright install chromium`.",
        file=sys.stderr,
    )
    raise SystemExit(2) from exc


SKILL = "login-process"
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
)
VIEWPORT = {"width": 1366, "height": 900}
TARGET_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$")
LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
MASK_EMAIL_RE = re.compile(
    r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"
)
JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
AUTH_COOKIE_RE = re.compile(
    r"(?i)(sess|auth|token|jwt|sid|remember|logged|access|refresh|identity)"
)
FLOW_PATH_RE = re.compile(
    r"(?i)/(?:log[-_]?in|sign[-_]?in|sign[-_]?up|register|verify|confirm|"
    r"activate|check[-_]?email|email[-_]?verification)"
)
SIGNUP_HINT_RE = re.compile(
    r"(?i)\b(sign ?up|register|create (?:an )?account|join|get started|"
    r"start (?:a )?trial|create account)\b"
)
LOGIN_HINT_RE = re.compile(r"(?i)\b(log ?in|sign ?in|continue)\b")
VERIFY_TEXT_RE = re.compile(
    r"(?i)(verif|confirm|activat|security code|one[- ]time|passcode|\botp\b|"
    r"sign[- ]?in code|login code|your code)"
)
LINK_HINT_RE = re.compile(
    r"(?i)(verif|confirm|activat|validate|token=|code=|email[-_]?verif|"
    r"magic[-_]?link)"
)
LINK_DENY_RE = re.compile(
    r"(?i)(unsubscribe|preferences|privacy|terms|help|support|about|contact|"
    r"abuse|mailto:|javascript:)"
)
COMMON_SIGNUP_PATHS = (
    "/signup",
    "/sign-up",
    "/register",
    "/create-account",
    "/auth/register",
    "/users/sign_up",
    "/account/register",
)
SKIP_MESSAGE_TEXT_RE = re.compile(
    r"(?i)^(from|subject|date|received|refresh|delete|inbox|spam|trash|sent|"
    r"compose|settings|logout|sign out|privacy|terms|cookie)$"
)

PASSWORD_ALPHABET = (
    string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
)

EMAIL_SELECTORS = (
    'input[type="email"]',
    'input[autocomplete="email"]',
    'input[name*="email" i]',
    'input[id*="email" i]',
    'input[placeholder*="email" i]',
    'input[aria-label*="email" i]',
)
PASSWORD_SELECTORS = (
    'input[autocomplete="new-password"]',
    'input[name*="new_password" i]',
    'input[name*="new-password" i]',
    'input[type="password"]',
)
USERNAME_SELECTORS = (
    'input[name*="username" i]',
    'input[id*="username" i]',
    'input[name*="user_name" i]',
    'input[name="login"]',
    'input[name="handle"]',
    'input[placeholder*="username" i]',
)
FULL_NAME_SELECTORS = (
    'input[autocomplete="name"]',
    'input[name="name"]',
    'input[name*="fullname" i]',
    'input[name*="full_name" i]',
    'input[placeholder*="full name" i]',
)
FIRST_NAME_SELECTORS = (
    'input[autocomplete="given-name"]',
    'input[name*="first" i]',
    'input[id*="first" i]',
)
LAST_NAME_SELECTORS = (
    'input[autocomplete="family-name"]',
    'input[name*="last" i]',
    'input[id*="last" i]',
)
OTP_SELECTORS = (
    'input[autocomplete="one-time-code"]',
    'input[inputmode="numeric"]',
    'input[name*="otp" i]',
    'input[id*="otp" i]',
    'input[name*="code" i]',
    'input[id*="code" i]',
    'input[placeholder*="code" i]',
)

CAPTCHA_JS = r"""
() => {
  const selectors = [
    'iframe[src*="recaptcha"]',
    'iframe[src*="hcaptcha"]',
    'iframe[src*="challenges.cloudflare.com"]',
    '.g-recaptcha',
    '.h-captcha',
    '.cf-turnstile',
    '[class*="turnstile"]',
    '[data-sitekey]',
    '#cf-challenge-running',
    '#challenge-form',
    '#challenge-stage'
  ];
  for (const sel of selectors) {
    const nodes = document.querySelectorAll(sel);
    for (const el of nodes) {
      const rect = el.getBoundingClientRect();
      if (rect.width > 0 || rect.height > 0) return sel;
    }
  }
  const text = document.body ? document.body.innerText.toLowerCase() : '';
  if (/(verify (that )?you are (a )?human|checking your browser|i'?m not a robot|complete the captcha|attention required)/.test(text)) {
    return 'page-text';
  }
  return '';
}
"""

AUTH_HINT_JS = r"""
() => {
  const text = document.body ? document.body.innerText.toLowerCase() : '';
  if (/\b(log ?out|sign ?out)\b/.test(text)) return true;
  const nodes = Array.from(document.querySelectorAll('a, button'));
  return nodes.some((el) => /\b(log ?out|sign ?out|my account|dashboard|profile)\b/
    .test((el.innerText || '').toLowerCase()));
}
"""

STORAGE_JS = r"""
() => {
  const out = {};
  const interesting = /(token|jwt|auth|access|refresh|session|id_token|api_key|apikey|credential)/i;
  const scan = (store, prefix) => {
    for (let i = 0; i < store.length; i += 1) {
      const key = store.key(i);
      if (!key) continue;
      const value = store.getItem(key);
      if (value === null || value === undefined) continue;
      if (interesting.test(key) && String(value).length >= 8) {
        out[prefix + key] = String(value).slice(0, 8192);
      }
    }
  };
  scan(window.localStorage, 'LOCALSTORAGE_');
  scan(window.sessionStorage, 'SESSIONSTORAGE_');
  return out;
}
"""


class LoginError(RuntimeError):
    """Recoverable flow error with an exit code."""

    def __init__(self, message: str, code: int = 1) -> None:
        super().__init__(message)
        self.code = code


class MailProviderError(RuntimeError):
    """Temp-mail provider could not be prepared."""


@dataclass(frozen=True)
class MailProvider:
    name: str
    home_url: str
    address_selectors: tuple[str, ...]
    address_patterns: tuple[str, ...]
    message_selectors: tuple[str, ...]
    static_domain: str | None = None
    needs_inbox_name: bool = False


PROVIDERS: tuple[MailProvider, ...] = (
    MailProvider(
        name="guerrillamail",
        home_url="https://www.guerrillamail.com/",
        address_selectors=(
            "#email-widget",
            "#gm-email",
            "span[id*='email' i]",
            "input[id*='email' i]",
        ),
        address_patterns=(
            r"[A-Za-z0-9._%+-]+@(?:guerrillamail|sharklasers|grr\.la|spam4\.me)"
            r"[A-Za-z0-9.-]*",
        ),
        message_selectors=(
            "#mail-list tr a",
            "#mail-list a",
            "table[id*='mail' i] a",
        ),
    ),
    MailProvider(
        name="1secmail",
        home_url="https://www.1secmail.com/",
        address_selectors=(
            "#mainEmail",
            "input#mainEmail",
            "input[id*='email' i]",
            "input[name*='email' i]",
        ),
        address_patterns=(
            r"[A-Za-z0-9._%+-]+@(?:1secmail|1sec\.mail|wwjmp|esiix)"
            r"[A-Za-z0-9.-]*",
        ),
        message_selectors=(
            "#mailList a",
            "#mail-list a",
            "table[id*='mail' i] a",
            ".mailbox a[href]",
        ),
    ),
    MailProvider(
        name="mailinator",
        home_url="https://www.mailinator.com/v4/public/inboxes.jsp?to={inbox}",
        address_selectors=("#inbox-id", "input#inbox-id", ".inbox-name"),
        address_patterns=(),
        message_selectors=(
            "#inbox_table tbody tr",
            "#inbox_table tr",
            "table[id*='inbox' i] tbody tr",
        ),
        static_domain="mailinator.com",
        needs_inbox_name=True,
    ),
)

GENERIC_MESSAGE_SELECTORS = (
    "main a[href]",
    "#inbox a[href]",
    "#mail-list a[href]",
    "table a[href]",
)
MAIL_HOST_SUFFIXES = (
    "guerrillamail.com",
    "guerrillamailblock.com",
    "sharklasers.com",
    "grr.la",
    "spam4.me",
    "1secmail.com",
    "1sec.mail",
    "wwjmp.com",
    "esiix.com",
    "mailinator.com",
    "mail.tm",
)


# ---------------------------------------------------------------------------
# Redaction and logging
# ---------------------------------------------------------------------------

_REDACTIONS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            r"(?i)\b(authorization\s*[:=]\s*)(bearer|basic|token)\s+[^\s,;\"']+"
        ),
        r"\1\2 <redacted>",
    ),
    (
        re.compile(r"(?i)\b(cookie|set-cookie)\s*:\s*[^\r\n]+"),
        r"\1: <redacted>",
    ),
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|"
            r"refresh[_-]?token|id[_-]?token|csrf|xsrf|bearer|cookie|otp|passcode)"
            r"\s*[=:]\s*[^\s&,;\"']+"
        ),
        r"\1=<redacted>",
    ),
    (
        re.compile(
            r"(?i)([?&](?:token|code|key|auth|session|otp|password|secret)=)[^&\s#]+"
        ),
        r"\1<redacted>",
    ),
    (JWT_RE, "<redacted-jwt>"),
    # Drop whole query strings/fragments: signed links and tokens often live there.
    (
        re.compile(r"(https?://[^\s?#]+)[?#][^\s]*", re.I),
        r"\1<redacted-params>",
    ),
)


def redact(value: object) -> str:
    """Redact credentials, cookies, tokens, and email local-parts."""
    text = str(value)
    for pattern, replacement in _REDACTIONS:
        text = pattern.sub(replacement, text)
    text = MASK_EMAIL_RE.sub(lambda m: f"{m.group(1)}***{m.group(2)}", text)
    return text.replace("\r", " ").replace("\n", " ").replace("\t", " ")[:4000]


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class PhaseLog:
    """Append-only redacted log under workspace/<target>/logs/."""

    def __init__(self, path: Path, target: str, label: str) -> None:
        self.path = path
        self.target = target
        self.label = label
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)

    def write(self, event: str, **fields: object) -> None:
        parts = [
            f"[{utc_now()}]",
            f"skill={SKILL}",
            f"target={self.target}",
            f"account={self.label}",
            f"event={event}",
        ]
        for key, value in fields.items():
            parts.append(f"{key}={redact(value)}")
        try:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(" ".join(parts) + "\n")
        except OSError as exc:
            print(f"[{SKILL}] WARNING: cannot write log: {exc}", file=sys.stderr)


# ---------------------------------------------------------------------------
# Argument and path validation
# ---------------------------------------------------------------------------

def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {value!r}") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("value must be >= 1")
    return number


def normalize_target(raw: str) -> str:
    target = raw.strip().lower().rstrip(".")
    if ".." in target or not TARGET_RE.match(target):
        raise SystemExit(
            f"ERROR: invalid --target {raw!r}; use a lowercase hostname such as "
            "app.example.com"
        )
    return target


def normalize_label(raw: str) -> str:
    label = raw.strip().lower()
    if not LABEL_RE.match(label):
        raise SystemExit(
            f"ERROR: invalid --account-label {raw!r}; use 1-32 chars from "
            "[a-z0-9_-] starting with a letter or digit"
        )
    return label


def repo_root() -> Path:
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "AGENTS.md").is_file() and (parent / "skills").is_dir():
            return parent
    return here.parents[3]


def resolve_workspace(raw: str | None, target: str) -> Path:
    """Require the workspace to be exactly <repo>/workspace/<target>."""
    root = repo_root()
    allowed = (root / "workspace").resolve()
    candidate = (
        Path(raw).expanduser()
        if raw
        else (root / "workspace" / target)
    )
    if not candidate.is_absolute():
        candidate = (Path.cwd() / candidate).resolve()
    else:
        candidate = candidate.resolve()
    if candidate != (allowed / target):
        raise SystemExit(
            "ERROR: --workspace must resolve to "
            f"{allowed / target} (workspace isolation); got {candidate}"
        )
    return candidate


def same_site(host: str, target: str) -> bool:
    host = (host or "").lower().strip(".")
    return bool(host) and (host == target or host.endswith("." + target))


def cookie_in_scope(cookie: dict, target: str) -> bool:
    domain = str(cookie.get("domain") or "").lstrip(".").lower()
    if not domain:
        return False
    return (
        domain == target
        or target.endswith("." + domain)
        or domain.endswith("." + target)
    )


def validate_url(value: str, target: str, flag: str) -> str:
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"}:
        raise SystemExit(f"ERROR: {flag} must be an http(s) URL")
    if not same_site(parts.hostname or "", target):
        raise SystemExit(
            f"ERROR: {flag} host {parts.hostname!r} is outside the authorized "
            f"target {target!r}"
        )
    return value


def git_ignored(root: Path, path: Path) -> tuple[bool, str]:
    git = shutil.which("git")
    if not git:
        return False, "git-not-installed"
    try:
        proc = subprocess.run(
            [git, "-C", str(root), "check-ignore", "-q", str(path)],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"git-check-failed: {type(exc).__name__}"
    return proc.returncode == 0, f"git-exit={proc.returncode}"


def install_scope_guard(context, target: str, log: PhaseLog) -> None:
    """Allow top-level navigation only to the target or the mail providers."""

    def allowed(host: str) -> bool:
        if same_site(host, target):
            return True
        return any(
            host == suffix or host.endswith("." + suffix)
            for suffix in MAIL_HOST_SUFFIXES
        )

    def handler(route, request) -> None:
        try:
            if not request.is_navigation_request():
                route.continue_()
                return
            frame = request.frame
            if frame != frame.page.main_frame:
                route.continue_()
                return
            parts = urlsplit(request.url)
            if parts.scheme not in {"http", "https"}:
                route.continue_()
                return
            host = (parts.hostname or "").lower()
            if allowed(host):
                route.continue_()
                return
            log.write("navigation_blocked", host=host)
            route.abort()
        except Exception as exc:  # pragma: no cover - handler safety
            log.write("route_guard_error", error=type(exc).__name__)
            try:
                route.continue_()
            except Exception:
                pass

    context.route("**/*", handler)


# ---------------------------------------------------------------------------
# Small browser helpers
# ---------------------------------------------------------------------------

def visible(locator) -> bool:
    try:
        return locator.count() > 0 and locator.is_visible()
    except PlaywrightError:
        return False


def fill_first(
    page,
    selectors: Sequence[str],
    value: str,
    log: PhaseLog,
    field: str,
    overwrite: bool = True,
) -> bool:
    for selector in selectors:
        try:
            locator = page.locator(selector)
            for index in range(min(locator.count(), 5)):
                element = locator.nth(index)
                if not (visible(element) and element.is_editable()):
                    continue
                if not overwrite:
                    try:
                        if (element.input_value(timeout=1000) or "").strip():
                            continue
                    except PlaywrightError:
                        pass
                element.fill(value, timeout=5000)
                log.write("field_filled", field=field, selector=selector)
                return True
        except PlaywrightError:
            continue
    log.write("field_missing", field=field)
    return False


def fill_visible_passwords(page, password: str, log: PhaseLog) -> int:
    count = 0
    try:
        locator = page.locator('input[type="password"]')
        for index in range(min(locator.count(), 4)):
            element = locator.nth(index)
            if visible(element) and element.is_editable():
                element.fill(password, timeout=5000)
                count += 1
    except PlaywrightError as exc:
        log.write("password_fill_failed", error=type(exc).__name__)
    log.write("passwords_filled", count=count)
    return count


def accept_agreement_checkboxes(page, log: PhaseLog) -> int:
    """Check only terms/consent boxes; never marketing opt-ins."""
    accepted = 0
    try:
        boxes = page.locator('input[type="checkbox"]')
        for index in range(min(boxes.count(), 15)):
            box = boxes.nth(index)
            if not visible(box):
                continue
            try:
                if box.is_checked():
                    continue
                label_text = box.evaluate(
                    """(el) => {
                        let text = '';
                        if (el.id) {
                            const label = document.querySelector(
                                'label[for="' + CSS.escape(el.id) + '"]');
                            if (label) text = label.innerText || '';
                        }
                        if (!text && el.closest('label')) {
                            text = el.closest('label').innerText || '';
                        }
                        if (!text) text = el.getAttribute('aria-label') || '';
                        return text.toLowerCase();
                    }"""
                )
                if re.search(
                    r"marketing|newsletter|promotion|offers|updates",
                    label_text or "",
                ):
                    continue
                if re.search(
                    r"terms|agree|privacy|policy|conditions|consent|i have read",
                    label_text or "",
                ):
                    box.check(timeout=5000)
                    accepted += 1
            except PlaywrightError:
                continue
    except PlaywrightError:
        pass
    if accepted:
        log.write("agreement_checkboxes_accepted", count=accepted)
    return accepted


def submit_form(page, log: PhaseLog) -> bool:
    selectors = (
        'form button[type="submit"]',
        'form input[type="submit"]',
        'button[type="submit"]',
        'input[type="submit"]',
    )
    for selector in selectors:
        try:
            locator = page.locator(selector)
            for index in range(min(locator.count(), 5)):
                element = locator.nth(index)
                if visible(element) and element.is_enabled():
                    element.click(timeout=10000)
                    log.write("submitted", selector=selector)
                    return True
        except PlaywrightError:
            continue
    try:
        buttons = page.locator("button, input[type='button']")
        for index in range(min(buttons.count(), 25)):
            element = buttons.nth(index)
            if not visible(element):
                continue
            text = (element.inner_text() or element.get_attribute("value") or "").strip()
            if SIGNUP_HINT_RE.search(text) or LOGIN_HINT_RE.search(text):
                element.click(timeout=10000)
                log.write("submitted", selector="text", text=text[:40])
                return True
    except PlaywrightError:
        pass
    for selector in (
        'input[type="password"]',
        'input[autocomplete="one-time-code"]',
        'input[type="email"]',
    ):
        try:
            element = page.locator(selector).first
            if visible(element):
                element.press("Enter")
                log.write("submitted", selector="enter")
                return True
        except PlaywrightError:
            continue
    log.write("submit_button_missing")
    return False


def detect_captcha(page) -> str:
    try:
        return str(page.evaluate(CAPTCHA_JS) or "")
    except PlaywrightError:
        return ""


def wait_for_human(
    page,
    headless: bool,
    timeout: int,
    log: PhaseLog,
    label: str,
    notice_state: dict,
) -> bool:
    selector = detect_captcha(page)
    if not selector:
        notice_state["captcha_notified"] = False
        return True
    if headless:
        log.write("captcha_detected_headless", selector=selector)
        print(
            f"[{SKILL}] {label}: human-verification challenge detected but the "
            "browser is headless. Re-run without --headless so it can be solved.",
            file=sys.stderr,
        )
        return False
    log.write("captcha_detected", selector=selector, wait_s=timeout)
    if not notice_state.get("captcha_notified"):
        notice_state["captcha_notified"] = True
        print(
            f"[{SKILL}] {label}: complete the human-verification challenge in "
            f"the open browser window (waiting up to {timeout}s).",
            flush=True,
        )
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            page.wait_for_timeout(3000)
            if not detect_captcha(page):
                log.write("captcha_cleared")
                notice_state["captcha_notified"] = False
                return True
        except PlaywrightError:
            # Navigation happened; re-check after the new document settles.
            try:
                page.wait_for_load_state("domcontentloaded", timeout=20000)
            except PlaywrightError:
                pass
            if not detect_captcha(page):
                log.write("captcha_cleared_after_navigation")
                notice_state["captcha_notified"] = False
                return True
    log.write("captcha_timeout")
    return False


def wait_for_settle(page, timeout_ms: int = 1500) -> None:
    try:
        page.wait_for_load_state("domcontentloaded", timeout=30000)
    except PlaywrightTimeoutError:
        pass
    try:
        page.wait_for_timeout(timeout_ms)
    except PlaywrightError:
        pass


# ---------------------------------------------------------------------------
# Temp mail
# ---------------------------------------------------------------------------

def acquire_mailbox(
    page, provider: MailProvider, label: str, log: PhaseLog
) -> str:
    inbox = f"humus-{label}-{secrets.token_hex(3)}" if provider.needs_inbox_name else ""
    url = provider.home_url.format(inbox=inbox) if "{inbox}" in provider.home_url else provider.home_url
    log.write("mail_provider_open", provider=provider.name, url=url)
    page.goto(url, wait_until="domcontentloaded", timeout=60000)
    page.wait_for_timeout(2000)

    if provider.static_domain and inbox:
        address = f"{inbox}@{provider.static_domain}"
        log.write("mailbox_ready", provider=provider.name, address=address)
        return address

    for selector in provider.address_selectors:
        try:
            locator = page.locator(selector).first
            if not visible(locator):
                continue
            is_input = bool(locator.evaluate("(el) => el.tagName === 'INPUT'"))
            raw = locator.input_value(timeout=2000) if is_input else locator.inner_text(timeout=2000)
            match = EMAIL_RE.search(raw or "")
            if match:
                log.write("mailbox_ready", provider=provider.name, address=match.group(0))
                return match.group(0)
        except PlaywrightError:
            continue

    try:
        body = page.inner_text("body")
    except PlaywrightError:
        body = ""
    for pattern in provider.address_patterns:
        match = re.search(pattern, body, re.I)
        if match:
            log.write("mailbox_ready", provider=provider.name, address=match.group(0))
            return match.group(0)
    raise MailProviderError(
        f"{provider.name}: could not read a disposable address from the page"
    )


def message_candidates(page, provider: MailProvider) -> list[tuple[object, str, str]]:
    out: list[tuple[object, str, str]] = []
    seen: set[str] = set()
    selectors = tuple(provider.message_selectors) + GENERIC_MESSAGE_SELECTORS
    for selector in selectors:
        try:
            locator = page.locator(selector)
            total = min(locator.count(), 30)
        except PlaywrightError:
            continue
        for index in range(total):
            element = locator.nth(index)
            try:
                if not visible(element):
                    continue
                text = " ".join((element.inner_text() or "").split())[:200]
                if len(text) < 6 or SKIP_MESSAGE_TEXT_RE.match(text):
                    continue
                href = element.get_attribute("href") or ""
                if href.startswith("#") or href.lower().startswith("javascript:"):
                    href = ""
                key = (href or text).lower()
                if key in seen:
                    continue
                seen.add(key)
                out.append((element, text, href))
            except PlaywrightError:
                continue
        if out:
            break
    return out


def page_content(page) -> tuple[str, list[str]]:
    """Collect body text and links from the main frame and child iframes."""
    texts: list[str] = []
    links: list[str] = []
    for frame in page.frames:
        try:
            texts.append(frame.inner_text("body"))
        except PlaywrightError:
            pass
        try:
            links.extend(
                frame.eval_on_selector_all("a[href]", "els => els.map(a => a.href)")
            )
        except PlaywrightError:
            pass
    return "\n".join(texts), links


def read_message(
    context, mail_page, element, href: str
) -> tuple[str, list[str]]:
    """Open a message, return (body text, links)."""
    if href.startswith(("http://", "https://")):
        msg = context.new_page()
        try:
            msg.goto(href, wait_until="domcontentloaded", timeout=45000)
            msg.wait_for_timeout(700)
            return page_content(msg)
        finally:
            msg.close()

    before_ids = {id(page) for page in context.pages}
    before_url = mail_page.url
    element.click(timeout=10000)
    new_pages: list = []
    for _ in range(8):
        mail_page.wait_for_timeout(750)
        new_pages = [page for page in context.pages if id(page) not in before_ids]
        if new_pages or mail_page.url != before_url:
            break
    if new_pages:
        msg = new_pages[-1]
        try:
            msg.wait_for_load_state("domcontentloaded", timeout=45000)
            msg.wait_for_timeout(700)
            return page_content(msg)
        finally:
            msg.close()

    if mail_page.url != before_url:
        try:
            mail_page.wait_for_load_state("domcontentloaded", timeout=45000)
            return page_content(mail_page)
        finally:
            try:
                mail_page.go_back(wait_until="domcontentloaded", timeout=45000)
            except PlaywrightError:
                pass

    return page_content(mail_page)


def extract_otp(text: str) -> str | None:
    contextual = re.search(
        r"(?i)(?:otp|passcode|one[- ]time|verification|security|login|sign[- ]?in|"
        r"confirm)[^0-9]{0,60}([0-9]{4,8})\b",
        text,
    )
    if contextual:
        return contextual.group(1)
    for match in re.finditer(r"\b([0-9]{4,8})\b", text):
        value = match.group(1)
        if re.fullmatch(r"(?:19|20)[0-9]{2}", value):
            continue
        return value
    return None


def extract_verification_link(
    body: str, links: Iterable[str], target: str
) -> str | None:
    """Return a verification link only when it stays on the authorized target."""
    candidates = [
        link
        for link in links
        if link.startswith(("http://", "https://"))
        and same_site(urlsplit(link).hostname or "", target)
        and not LINK_DENY_RE.search(link)
    ]
    # Prefer a link whose own URL looks like verification, not a generic site link.
    for link in candidates:
        if LINK_HINT_RE.search(link):
            return link
    if LINK_HINT_RE.search(body[:5000]):
        for link in candidates:
            path = urlsplit(link).path
            if path not in {"", "/"}:
                return link
    return None


def poll_mailbox(
    context,
    mail_page,
    provider: MailProvider,
    target: str,
    timeout: int,
    interval: int,
    log: PhaseLog,
) -> tuple[str | None, str | None]:
    deadline = time.monotonic() + timeout
    seen: set[str] = set()
    while time.monotonic() < deadline:
        try:
            mail_page.reload(wait_until="domcontentloaded", timeout=45000)
        except PlaywrightError as exc:
            log.write("mail_refresh_failed", error=type(exc).__name__)
        for element, text, href in message_candidates(mail_page, provider):
            key = (href or text).lower()
            if key in seen:
                continue
            seen.add(key)
            try:
                body, links = read_message(context, mail_page, element, href)
            except PlaywrightError as exc:
                log.write("mail_read_failed", error=type(exc).__name__)
                continue
            if not VERIFY_TEXT_RE.search(f"{text}\n{body}"):
                log.write("mail_skipped_non_verification", chars=len(text))
                continue
            otp = extract_otp(body)
            link = extract_verification_link(body, links, target)
            log.write(
                "mail_verification_candidate",
                otp=bool(otp),
                link=bool(link),
            )
            if otp or link:
                return otp, link
        try:
            mail_page.wait_for_timeout(interval * 1000)
        except PlaywrightError:
            time.sleep(interval)
    log.write("mail_poll_timeout", timeout_s=timeout)
    return None, None


# ---------------------------------------------------------------------------
# Signup discovery and completion
# ---------------------------------------------------------------------------

def has_password_field(page) -> bool:
    try:
        return page.locator('input[type="password"]').count() > 0
    except PlaywrightError:
        return False


def load_in_scope(page, url: str, target: str, timeout: int, log: PhaseLog):
    response = page.goto(url, wait_until="domcontentloaded", timeout=timeout)
    if not same_site(urlsplit(page.url).hostname or "", target):
        log.write("out_of_scope_redirect", host=urlsplit(page.url).hostname or "")
        return None
    return response


def discover_signup(
    page, target: str, start_url: str, log: PhaseLog
) -> str:
    origin = f"https://{target}/"
    starts = [start_url] if start_url else []
    starts.append(origin)

    for url in starts:
        log.write("signup_discover_open", url=url)
        try:
            response = load_in_scope(page, url, target, 60000, log)
            page.wait_for_timeout(1200)
        except PlaywrightError as exc:
            log.write("signup_discover_nav_failed", url=url, error=type(exc).__name__)
            continue
        if response is None:
            continue
        if url == start_url and has_password_field(page):
            try:
                page_text = page.inner_text("body")[:6000]
            except PlaywrightError:
                page_text = ""
            if SIGNUP_HINT_RE.search(page_text):
                log.write("signup_found", source="start-url", url=url)
                return url

        try:
            anchors = page.eval_on_selector_all(
                "a[href]",
                """els => els.map(a => ({
                    href: a.href,
                    text: (a.innerText || '').trim(),
                    aria: a.getAttribute('aria-label') || ''
                }))""",
            )
        except PlaywrightError:
            anchors = []

        scored: list[tuple[int, str]] = []
        for anchor in anchors:
            href = str(anchor.get("href") or "")
            host = urlsplit(href).hostname or ""
            if not same_site(host, target):
                continue
            haystack = f"{anchor.get('text', '')} {anchor.get('aria', '')} {href}"
            score = 0
            if SIGNUP_HINT_RE.search(haystack):
                score += 3
            if re.search(r"(?i)sign[-_ ]?up|register|create[-_ ]?account", href):
                score += 2
            if score:
                scored.append((score, href))
        scored.sort(key=lambda item: item[0], reverse=True)

        for _, href in scored[:3]:
            try:
                if load_in_scope(page, href, target, 60000, log) is None:
                    continue
                page.wait_for_timeout(1200)
                if has_password_field(page):
                    log.write("signup_found", source="link", url=href)
                    return href
            except PlaywrightError as exc:
                log.write(
                    "signup_link_failed", url=href, error=type(exc).__name__
                )

        for path in COMMON_SIGNUP_PATHS:
            candidate = origin.rstrip("/") + path
            try:
                response = load_in_scope(page, candidate, target, 45000, log)
                page.wait_for_timeout(700)
                if response is None:
                    continue
                status = response.status if response else 0
                if status and status < 400 and has_password_field(page):
                    log.write("signup_found", source="path", url=candidate, status=status)
                    return candidate
            except PlaywrightError:
                continue

    raise LoginError("no signup/registration form could be discovered", code=3)


def fill_registration(
    page, address: str, password: str, label: str, log: PhaseLog
) -> None:
    if not fill_first(page, EMAIL_SELECTORS, address, log, "email"):
        raise LoginError("registration form has no fillable email field", code=3)
    if fill_visible_passwords(page, password, log) == 0:
        raise LoginError("registration form has no fillable password field", code=3)

    local = address.split("@", 1)[0]
    username = re.sub(r"[^a-z0-9]", "", local.lower()) or f"humustest{secrets.token_hex(3)}"
    if not username[0].isalpha():
        username = "t" + username
    username = username[:24]
    fill_first(page, USERNAME_SELECTORS, username, log, "username", overwrite=False)

    display = f"Humus {label.capitalize()}"
    fill_first(page, FULL_NAME_SELECTORS, display, log, "full_name", overwrite=False)
    fill_first(page, FIRST_NAME_SELECTORS, "Humus", log, "first_name", overwrite=False)
    fill_first(
        page,
        LAST_NAME_SELECTORS,
        label.capitalize(),
        log,
        "last_name",
        overwrite=False,
    )

    accept_agreement_checkboxes(page, log)


def enter_otp(page, otp: str, log: PhaseLog) -> bool:
    try:
        single = page.locator('input[maxlength="1"]')
        if single.count() >= 4 and len(otp) >= 4:
            filled = 0
            for index in range(min(single.count(), len(otp))):
                element = single.nth(index)
                if visible(element):
                    element.fill(otp[index], timeout=4000)
                    filled += 1
            if filled >= 4:
                log.write("otp_filled", mode="split", digits=filled)
                submit_form(page, log)
                return True
    except PlaywrightError:
        pass

    for selector in OTP_SELECTORS:
        try:
            locator = page.locator(selector)
            for index in range(min(locator.count(), 5)):
                element = locator.nth(index)
                if visible(element) and element.is_editable():
                    element.fill(otp, timeout=5000)
                    log.write("otp_filled", mode="single", selector=selector)
                    submit_form(page, log)
                    return True
        except PlaywrightError:
            continue
    log.write("otp_input_missing")
    return False


def page_wants_verification(page) -> bool:
    try:
        if page.locator('input[autocomplete="one-time-code"]').count() > 0:
            return True
        if re.search(
            r"(?i)/(?:verify|confirm|activate|email[-_]?verification|check[-_]?email)",
            urlsplit(page.url).path,
        ):
            return True
        text = page.inner_text("body")[:6000]
    except PlaywrightError:
        return False
    return bool(
        re.search(
            r"(?i)(verify your email|confirm your email|check your (?:email|inbox)|"
            r"we sent (?:you )?(?:a|an) (?:code|link)|verification (?:code|link)|"
            r"activate your account)",
            text,
        )
    )


def wait_until_verification_required(page, timeout: int = 12) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if page_wants_verification(page):
            return True
        try:
            page.wait_for_timeout(1000)
        except PlaywrightError:
            time.sleep(1)
    return False


def handle_mailbox_verification(
    context,
    mail_page,
    target_page,
    provider: MailProvider,
    target: str,
    timeout: int,
    interval: int,
    headless: bool,
    captcha_timeout: int,
    label: str,
    notice_state: dict,
    log: PhaseLog,
) -> bool:
    otp, link = poll_mailbox(
        context, mail_page, provider, target, timeout, interval, log
    )
    if link:
        if not same_site(urlsplit(link).hostname or "", target):
            log.write("verification_link_out_of_scope")
        else:
            try:
                load_in_scope(target_page, link, target, 45000, log)
                log.write("verification_link_opened")
            except PlaywrightError as exc:
                log.write("verification_link_failed", error=type(exc).__name__)
    if otp and not enter_otp(target_page, otp, log):
        log.write("otp_present_but_no_input")
    wait_for_settle(target_page, 2000)
    if not wait_for_human(
        target_page,
        headless,
        captcha_timeout,
        log,
        f"account {label}",
        notice_state,
    ):
        return False
    if not link and not otp:
        log.write("verification_not_received")
    return bool(otp or link)


def wait_for_manual_verification(
    page, timeout: int, interval: int, log: PhaseLog
) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not page_wants_verification(page):
            log.write("manual_verification_done")
            return True
        try:
            page.wait_for_timeout(interval * 1000)
        except PlaywrightError:
            time.sleep(interval)
    log.write("manual_verification_timeout")
    return False


# ---------------------------------------------------------------------------
# Session capture
# ---------------------------------------------------------------------------

def target_cookies(context, target: str) -> list[dict]:
    try:
        cookies = context.cookies()
    except PlaywrightError:
        return []
    return [cookie for cookie in cookies if cookie_in_scope(cookie, target)]


def auth_hint(page) -> bool:
    try:
        return bool(page.evaluate(AUTH_HINT_JS))
    except PlaywrightError:
        return False


def on_flow_url(page) -> bool:
    try:
        path = urlsplit(page.url).path
    except ValueError:
        return False
    return bool(FLOW_PATH_RE.search(path))


def storage_tokens(page) -> dict[str, str]:
    try:
        data = page.evaluate(STORAGE_JS)
    except PlaywrightError:
        return {}
    if not isinstance(data, dict):
        return {}
    clean: dict[str, str] = {}
    for key, value in data.items():
        text = str(key)
        if re.fullmatch(r"[A-Za-z0-9_]{1,200}", text) and isinstance(value, str):
            clean[text] = value
    return clean


def is_authenticated(
    cookies: Sequence[dict],
    tokens: dict[str, str],
    bearer: Sequence[str],
    hint: bool,
    flow_url: bool,
) -> bool:
    if tokens or bearer:
        return True
    if hint:
        return True
    if not flow_url and any(
        AUTH_COOKIE_RE.search(str(cookie.get("name", ""))) for cookie in cookies
    ):
        return True
    return False


def wait_for_auth(
    context,
    page,
    target: str,
    bearer: list[str],
    timeout: int,
    interval: int,
    log: PhaseLog,
) -> tuple[list[dict], dict[str, str], bool]:
    deadline = time.monotonic() + timeout
    cookies: list[dict] = []
    tokens: dict[str, str] = {}
    hint = False
    while time.monotonic() < deadline:
        cookies = target_cookies(context, target)
        tokens = storage_tokens(page)
        hint = auth_hint(page)
        if is_authenticated(cookies, tokens, bearer, hint, on_flow_url(page)):
            return cookies, tokens, hint
        try:
            page.wait_for_timeout(interval * 1000)
        except PlaywrightError:
            time.sleep(interval)
        try:
            page.reload(wait_until="domcontentloaded", timeout=45000)
        except PlaywrightError:
            pass
    cookies = target_cookies(context, target)
    tokens = storage_tokens(page)
    return cookies, tokens, auth_hint(page)


def read_only_auth_check(page, target: str, log: PhaseLog) -> bool:
    """One GET of the target root; report only an auth hint boolean."""
    try:
        response = page.goto(
            f"https://{target}/", wait_until="domcontentloaded", timeout=45000
        )
        page.wait_for_timeout(800)
        status = response.status if response else 0
        hint = auth_hint(page) and not on_flow_url(page)
        log.write(
            "read_only_auth_check",
            status=status,
            authenticated_hint=bool(hint),
        )
        return bool(hint)
    except PlaywrightError as exc:
        log.write("read_only_auth_check_failed", error=type(exc).__name__)
        return False


def private_write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    descriptor = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(content)
    os.replace(temp, path)
    os.chmod(path, 0o600)


def env_key(raw: str) -> str:
    key = re.sub(r"[^A-Za-z0-9_]", "_", raw).upper()
    if not key or key[0].isdigit():
        key = "TOKEN_" + key
    return key[:180]


def build_env(
    target: str,
    label: str,
    address: str,
    login_url: str,
    storage_path: Path,
    cookies: Sequence[dict],
    tokens: dict[str, str],
    bearer: Sequence[str],
    created: str,
) -> str:
    lines = [
        f"# {SKILL} session material for {target} account {label}",
        f"# Generated {created}. Treat as a secret. Do not commit or share.",
        "# Load with: set -a; . <this file>; set +a",
        f"AUTH_TARGET={shlex.quote(target)}",
        f"AUTH_ACCOUNT_LABEL={shlex.quote(label)}",
        f"AUTH_EMAIL={shlex.quote(address)}",
        f"AUTH_CREATED_UTC={shlex.quote(created)}",
        f"AUTH_LOGIN_URL={shlex.quote(login_url)}",
        f"AUTH_STORAGE_STATE={shlex.quote(str(storage_path))}",
    ]
    cookie_header = "; ".join(
        f"{cookie.get('name')}={cookie.get('value')}" for cookie in cookies
    )
    if cookie_header:
        lines.append(f"COOKIE_HEADER={shlex.quote(cookie_header)}")
    if bearer:
        lines.append(f"AUTH_BEARER={shlex.quote(bearer[0])}")
    seen: set[str] = set()
    for raw_key, value in tokens.items():
        key = env_key(raw_key)
        while key in seen:
            key += "_"
        seen.add(key)
        lines.append(f"{key}={shlex.quote(value)}")
    return "\n".join(lines) + "\n"


def update_accounts_tsv(
    path: Path,
    row: dict[str, object],
    log: PhaseLog,
) -> None:
    header = [
        "label",
        "email",
        "created_utc",
        "login_url",
        "storage_state",
        "env_file",
        "cookie_count",
        "bearer",
        "storage_keys",
    ]

    def cell(value: object) -> str:
        return str(value).replace("\t", " ").replace("\n", " ")[:500]

    rows: list[list[str]] = []
    if path.exists():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip() or line.startswith("label\t"):
                continue
            parts = line.split("\t")
            if parts and parts[0] != cell(row["label"]):
                rows.append(parts)
    rows.append([cell(row[column]) for column in header])
    rows.sort(key=lambda parts: parts[0])
    content = "\t".join(header) + "\n"
    content += "".join("\t".join(parts) + "\n" for parts in rows)
    private_write(path, content)
    log.write("accounts_tsv_updated", rows=len(rows))


def save_storage_state(
    context, path: Path, target: str, log: PhaseLog
) -> None:
    state = context.storage_state()
    state["cookies"] = [
        cookie for cookie in state.get("cookies", []) if cookie_in_scope(cookie, target)
    ]
    filtered = []
    for origin in state.get("origins", []):
        host = urlsplit(str(origin.get("origin", ""))).hostname or ""
        if same_site(host, target):
            filtered.append(origin)
    state["origins"] = filtered
    private_write(path, json.dumps(state, separators=(",", ":")))
    log.write(
        "storage_state_saved",
        path=str(path),
        cookies=len(state["cookies"]),
        origins=len(state["origins"]),
    )


# ---------------------------------------------------------------------------
# Main flow
# ---------------------------------------------------------------------------

def generate_password(length: int = 20) -> str:
    while True:
        password = "".join(secrets.choice(PASSWORD_ALPHABET) for _ in range(length))
        if (
            any(char.islower() for char in password)
            and any(char.isupper() for char in password)
            and any(char.isdigit() for char in password)
            and any(char in "!@#$%^&*()-_=+" for char in password)
        ):
            return password


def run(args: argparse.Namespace, log: PhaseLog) -> int:
    target: str = args.target
    label: str = args.account_label
    workspace: Path = args.workspace_path
    auth_dir = workspace / "auth"
    auth_dir.mkdir(parents=True, exist_ok=True)

    storage_path = auth_dir / f"{label}_storage.json"
    env_path = auth_dir / f"{label}.env"
    accounts_path = auth_dir / "accounts.tsv"

    root = repo_root()
    for required in (storage_path, env_path, accounts_path):
        ignored, detail = git_ignored(root, required)
        if not ignored:
            log.write(
                "auth_path_not_ignored",
                path=required,
                detail=detail,
            )
            print(
                f"[{SKILL}] ERROR: {required} is not git-ignored. Add "
                "`workspace/` or explicit auth patterns to .gitignore, then re-run.",
                file=sys.stderr,
            )
            return 7
    log.write("gitignore_check", status="ok")

    password = generate_password()
    address: str | None = None
    mail_provider: MailProvider | None = None
    notice_state: dict[str, bool] = {}

    with sync_playwright() as playwright:
        try:
            browser = playwright.chromium.launch(headless=args.headless)
        except PlaywrightError as exc:
            log.write("browser_launch_failed", error=redact(exc))
            print(
                f"[{SKILL}] ERROR: Chromium could not start. Install it explicitly "
                "with `python3 -m playwright install chromium`.",
                file=sys.stderr,
            )
            return 2

        context = browser.new_context(
            user_agent=USER_AGENT,
            viewport=VIEWPORT,
            locale="en-US",
        )
        context.set_default_timeout(30000)
        install_scope_guard(context, target, log)
        bearer: list[str] = []

        def capture_auth_header(request) -> None:
            try:
                host = urlsplit(request.url).hostname or ""
                if not same_site(host, target):
                    return
                headers = request.headers
                value = headers.get("authorization") or headers.get("Authorization")
                if not value:
                    return
                scheme, _, token = value.partition(" ")
                if scheme.lower() == "bearer" and token.strip():
                    token = token.strip()
                    if token not in bearer:
                        bearer.append(token)
                        log.write("bearer_captured", chars=len(token))
            except Exception as exc:  # pragma: no cover - listener safety
                log.write("header_capture_failed", error=type(exc).__name__)

        context.on("request", capture_auth_header)
        mail_page = context.new_page()
        target_page = context.new_page()

        try:
            # 1. Disposable mailbox (unless the operator supplied one).
            if args.email:
                address = args.email
                log.write("mailbox_override", address=address)
            else:
                candidates = (
                    [provider for provider in PROVIDERS if provider.name == args.provider]
                    if args.provider
                    else list(PROVIDERS)
                )
                for provider in candidates:
                    try:
                        address = acquire_mailbox(mail_page, provider, label, log)
                        mail_provider = provider
                        break
                    except (MailProviderError, PlaywrightError) as exc:
                        log.write(
                            "mail_provider_failed",
                            provider=provider.name,
                            error=redact(exc),
                        )
                        try:
                            mail_page.goto("about:blank")
                        except PlaywrightError:
                            pass
                if not address:
                    print(
                        f"[{SKILL}] ERROR: no disposable mailbox provider worked; "
                        f"see {log.path}",
                        file=sys.stderr,
                    )
                    return 6

            # 2. Discover and fill the signup form.
            if args.signup_url:
                if load_in_scope(target_page, args.signup_url, target, 60000, log) is None:
                    raise LoginError("explicit --signup-url redirected out of scope", code=3)
                wait_for_settle(target_page)
                if not has_password_field(target_page):
                    raise LoginError(
                        "explicit --signup-url has no registration password field",
                        code=3,
                    )
                signup_url = args.signup_url
                log.write("signup_found", source="explicit", url=signup_url)
            else:
                start_url = args.login_url or ""
                signup_url = discover_signup(target_page, target, start_url, log)
            fill_registration(target_page, address, password, label, log)
            if not wait_for_human(
                target_page,
                args.headless,
                args.captcha_timeout,
                log,
                f"account {label}",
                notice_state,
            ):
                return 4
            submit_form(target_page, log)
            wait_for_settle(target_page)
            if not wait_for_human(
                target_page,
                args.headless,
                args.captcha_timeout,
                log,
                f"account {label}",
                notice_state,
            ):
                return 4

            # 3. Email verification.
            verification_done = False
            if wait_until_verification_required(target_page):
                log.write("verification_requested")
                if not mail_provider:
                    print(
                        f"[{SKILL}] {label}: verification needs the mailbox for "
                        f"{redact(address)}. Complete it in the browser window "
                        f"(waiting up to {args.verify_timeout}s).",
                        flush=True,
                    )
                    if not wait_for_manual_verification(
                        target_page,
                        args.verify_timeout,
                        args.poll_interval,
                        log,
                    ):
                        print(
                            f"[{SKILL}] ERROR: verification was not completed; "
                            f"see {log.path}",
                            file=sys.stderr,
                        )
                        return 5
                    verification_done = True
                else:
                    verified = handle_mailbox_verification(
                        context,
                        mail_page,
                        target_page,
                        mail_provider,
                        target,
                        args.verify_timeout,
                        args.poll_interval,
                        args.headless,
                        args.captcha_timeout,
                        label,
                        notice_state,
                        log,
                    )
                    if not verified:
                        log.write("verification_not_received")
                    verification_done = verified

            # 4. Establish and verify the authenticated session.
            cookies, tokens, _ = wait_for_auth(
                context,
                target_page,
                target,
                bearer,
                args.auth_timeout,
                max(2, args.poll_interval // 2),
                log,
            )
            authenticated = is_authenticated(
                cookies, tokens, bearer, auth_hint(target_page), on_flow_url(target_page)
            )
            if not authenticated and mail_provider and not verification_done:
                log.write("verification_fallback_poll")
                if handle_mailbox_verification(
                    context,
                    mail_page,
                    target_page,
                    mail_provider,
                    target,
                    args.verify_timeout,
                    args.poll_interval,
                    args.headless,
                    args.captcha_timeout,
                    label,
                    notice_state,
                    log,
                ):
                    cookies, tokens, _ = wait_for_auth(
                        context,
                        target_page,
                        target,
                        bearer,
                        args.auth_timeout,
                        max(2, args.poll_interval // 2),
                        log,
                    )
                    authenticated = is_authenticated(
                        cookies,
                        tokens,
                        bearer,
                        auth_hint(target_page),
                        on_flow_url(target_page),
                    )
            if not authenticated:
                log.write(
                    "session_unverified",
                    cookies=len(cookies),
                    storage_keys=len(tokens),
                    bearer=bool(bearer),
                )
                print(
                    f"[{SKILL}] ERROR: no authenticated session confirmed for "
                    f"{label}; see {log.path}",
                    file=sys.stderr,
                )
                return 5

            read_only = read_only_auth_check(target_page, target, log)
            cookies = target_cookies(context, target)
            tokens = storage_tokens(target_page)
            created = utc_now()

            # 5. Persist disk-only session material with 0600 permissions.
            save_storage_state(context, storage_path, target, log)
            env_text = build_env(
                target,
                label,
                address,
                signup_url,
                storage_path,
                cookies,
                tokens,
                bearer,
                created,
            )
            private_write(env_path, env_text)
            log.write(
                "env_saved",
                path=str(env_path),
                cookies=len(cookies),
                storage_keys=len(tokens),
                bearer=bool(bearer),
            )
            update_accounts_tsv(
                accounts_path,
                {
                    "label": label,
                    "email": address,
                    "created_utc": created,
                    "login_url": signup_url,
                    "storage_state": str(storage_path.relative_to(workspace)),
                    "env_file": str(env_path.relative_to(workspace)),
                    "cookie_count": len(cookies),
                    "bearer": "yes" if bearer else "no",
                    "storage_keys": len(tokens),
                },
                log,
            )

            log.write(
                "run_end",
                status="ok",
                cookies=len(cookies),
                storage_keys=len(tokens),
                bearer=bool(bearer),
                read_only_check=read_only,
            )
            print(
                f"[{SKILL}] account={label} session=ok "
                f"read_only_check={'yes' if read_only else 'no'} "
                f"cookies={len(cookies)} storage_keys={len(tokens)} "
                f"bearer={'yes' if bearer else 'no'} "
                f"paths={storage_path.relative_to(root)}, "
                f"{env_path.relative_to(root)}",
                flush=True,
            )
            return 0
        finally:
            for page in (mail_page, target_page):
                try:
                    page.close()
                except PlaywrightError:
                    pass
            try:
                context.close()
            except PlaywrightError:
                pass
            try:
                browser.close()
            except PlaywrightError:
                pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="auto_login.py",
        description=(
            "Register a disposable test account on an authorized target, "
            "verify it through a temp mailbox, and persist the session under "
            "workspace/<target>/auth/."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  python3 skills/03-login-process/scripts/auto_login.py \\\n"
            "    --target app.example.com --workspace workspace/app.example.com \\\n"
            "    --account-label user1\n\n"
            "  # second account for IDOR/BAC checks\n"
            "  python3 skills/03-login-process/scripts/auto_login.py \\\n"
            "    --target app.example.com --workspace workspace/app.example.com \\\n"
            "    --account-label user2 --headless\n\n"
            "Only run against targets with explicit written authorization for "
            "test-account creation. Never pass real credentials."
        ),
    )
    parser.add_argument("--target", required=True, help="authorized target hostname")
    parser.add_argument(
        "--workspace",
        help="must resolve to workspace/<target> (default: repo workspace/<target>)",
    )
    parser.add_argument(
        "--account-label",
        default="user1",
        help="session label, for example user1 or user2 (default: user1)",
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help="run headless; human-verification challenges then require a re-run",
    )
    parser.add_argument(
        "--login-url",
        help="optional login/start URL; signup links are auto-discovered if omitted",
    )
    parser.add_argument(
        "--signup-url",
        help="optional explicit registration URL (same site as --target)",
    )
    parser.add_argument(
        "--email",
        help="use this address instead of a temp mailbox; verification is manual",
    )
    parser.add_argument(
        "--provider",
        choices=[provider.name for provider in PROVIDERS],
        help="force one temp-mail provider instead of trying each in order",
    )
    parser.add_argument(
        "--verify-timeout",
        type=positive_int,
        default=300,
        help="seconds to wait for the verification email or manual step (default: 300)",
    )
    parser.add_argument(
        "--captcha-timeout",
        type=positive_int,
        default=300,
        help="seconds to wait for the operator to solve a challenge (default: 300)",
    )
    parser.add_argument(
        "--poll-interval",
        type=positive_int,
        default=10,
        help="seconds between mailbox polls (default: 10)",
    )
    parser.add_argument(
        "--auth-timeout",
        type=positive_int,
        default=45,
        help="seconds to wait for a session after verification (default: 45)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    target = normalize_target(args.target)
    label = normalize_label(args.account_label)
    args.target = target
    args.account_label = label
    args.workspace_path = resolve_workspace(args.workspace, target)

    if args.login_url:
        args.login_url = validate_url(args.login_url, target, "--login-url")
    if args.signup_url:
        args.signup_url = validate_url(args.signup_url, target, "--signup-url")
    if args.email and not EMAIL_RE.fullmatch(args.email.strip()):
        raise SystemExit("ERROR: --email is not a valid address")

    try:
        log = PhaseLog(
            args.workspace_path / "logs" / "03-login-process.log",
            target,
            label,
        )
    except OSError as exc:
        print(f"[{SKILL}] ERROR: cannot create phase log: {exc}", file=sys.stderr)
        return 1
    log.write(
        "run_start",
        step="auth.2",
        headless=bool(args.headless),
        workspace=str(args.workspace_path),
        provider=args.provider or "auto",
        signup_url=args.signup_url or "",
        login_url=args.login_url or "",
    )

    try:
        return run(args, log)
    except LoginError as exc:
        log.write("login_error", code=exc.code, error=redact(exc))
        print(f"[{SKILL}] ERROR: {redact(exc)}; see {log.path}", file=sys.stderr)
        return exc.code
    except KeyboardInterrupt:
        log.write("interrupted")
        print(f"[{SKILL}] interrupted; see {log.path}", file=sys.stderr)
        return 130
    except Exception as exc:  # noqa: BLE001 - top-level guard for redaction
        log.write("fatal", error=f"{type(exc).__name__}: {redact(exc)}")
        print(
            f"[{SKILL}] ERROR: {type(exc).__name__}; details in {log.path}",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
