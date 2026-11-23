#!/usr/bin/env python3
"""Capture runtime and lazy-loaded JavaScript from an authorized target.

The browser is used only against the live, authorized target. Files under
raw_js/ are never opened or executed by this script.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit, urlunsplit

try:
    from playwright.sync_api import TimeoutError as PlaywrightTimeoutError
    from playwright.sync_api import sync_playwright
except ImportError as exc:  # pragma: no cover - depends on local install
    print(f"ERROR: playwright is not available: {exc}", file=sys.stderr)
    raise SystemExit(2)


USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
)
MANIFEST_COLUMNS = [
    "sha256",
    "bytes",
    "http_status",
    "content_type",
    "source",
    "final_url",
    "local_path",
]
MAX_BODY_BYTES = 30 * 1024 * 1024
NAV_TIMEOUT_MS = 45_000
SETTLE_TIMEOUT_MS = 8_000
MAX_SCROLL_STEPS = 40
MAX_CLICKS_PER_PAGE = 4
MAX_POPUPS = 3
MAX_QUEUE = 500

DENY_TEXT = re.compile(
    r"\b(?:log\s*out|logout|sign\s*out|signout|delete|remove|destroy|erase|"
    r"submit|save|update|create|add|new|buy|purchase|pay|checkout|cancel|"
    r"unsubscribe|deactivate|reset|revoke|disable|drop|purge|upload|send|"
    r"confirm|terminate|close\s+account|change\s+password|edit|apply|"
    r"install|connect|disconnect|grant|deny|block|unblock|suspend|archive|"
    r"restore|continue)\b",
    re.I,
)
ALLOW_TEXT = re.compile(
    r"\b(?:menu|more|expand|collapse|dropdown|accordion|details|show|view|"
    r"load|next|previous|prev|open|toggle|tab|filter|sort|help|info|search)\b",
    re.I,
)
DENY_URL = re.compile(
    r"(?:log[-_]?out|sign[-_]?out|logout|delete|remove|destroy|unsubscribe|"
    r"deactivate|revoke|reset|checkout|purchase|pay|billing|cancel|drop|"
    r"purge|terminate|disable|delete[-_]?account)",
    re.I,
)
SKIP_EXTENSIONS = {
    ".js", ".mjs", ".css", ".map", ".json", ".xml", ".txt", ".pdf", ".zip",
    ".gz", ".tar", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".webm", ".mp3", ".wav",
    ".csv", ".xls", ".xlsx", ".doc", ".docx", ".ppt", ".pptx",
}
HTML_PREFIXES = (b"<!doctype html", b"<html")

CONTROL_JS = r"""
() => {
  if (!window.__humusCounter) window.__humusCounter = 0;
  const nodes = Array.from(document.querySelectorAll(
    'button, [role="tab"], summary, [aria-expanded], a[href^="#"]'
  ));
  const out = [];
  for (const el of nodes) {
    let id = el.getAttribute('data-humus-id');
    if (!id) {
      window.__humusCounter += 1;
      id = 'humus-' + window.__humusCounter;
      el.setAttribute('data-humus-id', id);
    }
    const style = window.getComputedStyle(el);
    const rect = el.getBoundingClientRect();
    const text = (el.innerText || el.value || el.getAttribute('aria-label') ||
      el.getAttribute('title') || '').trim().replace(/\s+/g, ' ').slice(0, 100);
    out.push({
      id,
      tag: el.tagName.toLowerCase(),
      role: (el.getAttribute('role') || '').toLowerCase(),
      type: (el.getAttribute('type') || '').toLowerCase(),
      text,
      inForm: !!el.closest('form'),
      expanded: el.getAttribute('aria-expanded'),
      href: el.getAttribute('href') || '',
      action: [el.getAttribute('onclick'), el.getAttribute('formaction'),
        el.getAttribute('data-action'), el.getAttribute('data-url'),
        el.getAttribute('data-href')].filter(Boolean).join(' ').slice(0, 300),
      clicked: el.getAttribute('data-humus-clicked') === '1',
      disabled: !!el.disabled || el.getAttribute('aria-disabled') === 'true',
      visible: style.display !== 'none' && style.visibility !== 'hidden' &&
        rect.width > 0 && rect.height > 0
    });
  }
  return out;
}
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_bool(value):
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {"1", "true", "yes", "y", "on"}:
        return True
    if text in {"0", "false", "no", "n", "off"}:
        return False
    raise argparse.ArgumentTypeError(f"invalid boolean value: {value!r}")


def positive_int(value):
    try:
        number = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid integer: {value!r}") from exc
    if number < 1:
        raise argparse.ArgumentTypeError("value must be >= 1")
    return number


def normalize_target(raw: str) -> str:
    value = raw.strip().lower().rstrip(".")
    if not value:
        raise ValueError("target is empty")
    if ".." in value or any(ch in value for ch in "/\\ \t\r\n"):
        raise ValueError("target contains a forbidden character")
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", value):
        raise ValueError("target must be a hostname with letters, digits, dots, or hyphens")
    labels = value.split(".")
    if any(
        not label or len(label) > 63 or label.startswith("-") or label.endswith("-")
        for label in labels
    ):
        raise ValueError("target contains an invalid DNS label")
    return value


def resolve_workspace(raw: str, target: str) -> Path:
    path = Path(raw).expanduser()
    if not path.is_absolute():
        path = Path.cwd() / path
    path = path.resolve()
    if path.name != target:
        raise ValueError(f"--workspace must end with the target name {target!r}")
    if path.parent.name != "workspace":
        raise ValueError("--workspace must use the workspace/<target> layout")
    if "skills" in path.parts:
        raise ValueError("--workspace must not be inside skills/")
    return path


def safe_url(url: str) -> str:
    try:
        parsed = urlsplit(url)
    except ValueError:
        return "<invalid-url>"
    if parsed.scheme not in {"http", "https"}:
        return f"{parsed.scheme or 'unknown'}://<redacted>"
    host = parsed.hostname or ""
    try:
        port = parsed.port
    except ValueError:
        port = None
    netloc = host + (f":{port}" if port else "")
    suffix = "?<redacted>" if parsed.query else ""
    return f"{parsed.scheme}://{netloc}{parsed.path or '/'}{suffix}"


def origin_key(url: str):
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if scheme == "https" else 80 if scheme == "http" else None
    return scheme, (parsed.hostname or "").lower(), port


def normalize_url(url: str) -> str:
    parsed = urlsplit(url)
    return urlunsplit(
        (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/", parsed.query, "")
    )


def same_origin(first: str, second: str) -> bool:
    return origin_key(first) == origin_key(second)


def slugify_path(path: str) -> str:
    text = unquote(path or "").strip("/")
    if not text:
        return "root"
    text = re.sub(r"\.(?:m?js|jsx|ts|tsx)$", "", text, flags=re.I)
    text = re.sub(r"[^A-Za-z0-9._-]+", "_", text)
    text = re.sub(r"_+", "_", text).strip("._-")
    return (text[:80].strip("._-") or "root")


def tsv_safe(value) -> str:
    return str(value).replace("\t", " ").replace("\r", " ").replace("\n", " ")


class PhaseLog:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._handle = path.open("a", encoding="utf-8", buffering=1)

    def write(self, message: str) -> None:
        self._handle.write(f"[{utc_now()}] {tsv_safe(message)}\n")

    def close(self) -> None:
        try:
            self._handle.close()
        except OSError:
            pass


class Capture:
    def __init__(self, target: str, workspace: Path, headless: bool, max_pages: int):
        self.target = target
        self.workspace = workspace
        self.headless = headless
        self.max_pages = max_pages
        self.base_url = f"https://{target}"
        self.raw_dir = workspace / "raw_js"
        self.map_dir = self.raw_dir / "sourcemaps"
        self.log_path = workspace / "logs" / "01b-js-browser-discover.log"
        self.manifest_path = self.raw_dir / "manifest.tsv"
        self.log = PhaseLog(self.log_path)
        self.known_hashes = set()
        self.manifest_columns = list(MANIFEST_COLUMNS)
        self.manifest_rows = 0
        self.visited = set()
        self.queued = set()
        self.queue = deque()
        self.blocked_hosts = set()
        self.popups = []
        self.popups_processed = 0
        self.pages_visited = 0
        self.page = None
        self.context = None
        self.closed = False
        self.counters = {
            "responses": 0,
            "js_candidates": 0,
            "saved": 0,
            "duplicates": 0,
            "duplicates_existing": 0,
            "rejected_html": 0,
            "rejected_empty": 0,
            "rejected_status": 0,
            "rejected_large": 0,
            "errors": 0,
            "bytes_saved": 0,
            "clicks": 0,
            "click_errors": 0,
            "popups": 0,
            "blocked_methods": 0,
            "blocked_out_of_scope": 0,
            "nav_errors": 0,
            "nav_timeouts": 0,
        }

    def in_scope(self, host) -> bool:
        host = (host or "").lower().rstrip(".")
        return host == self.target or host.endswith("." + self.target)

    def init_dirs(self) -> None:
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        self.map_dir.mkdir(parents=True, exist_ok=True)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def load_manifest(self) -> None:
        if not self.manifest_path.exists():
            self.log.write("step=manifest_missing path=raw_js/manifest.tsv")
            return
        try:
            with self.manifest_path.open("r", encoding="utf-8", errors="replace") as handle:
                first_line = True
                for raw in handle:
                    line = raw.rstrip("\n")
                    if not line.strip():
                        continue
                    fields = line.split("\t")
                    lowered = [field.strip().lower() for field in fields]
                    if first_line and "sha256" in lowered:
                        self.manifest_columns = [field.strip().lower() for field in fields]
                        first_line = False
                        continue
                    first_line = False
                    self.manifest_rows += 1
                    try:
                        index = self.manifest_columns.index("sha256")
                    except ValueError:
                        index = 0
                    if len(fields) > index:
                        value = fields[index].strip().lower()
                        if re.fullmatch(r"[0-9a-f]{64}", value):
                            self.known_hashes.add(value)
        except OSError as exc:
            self.log.write(f"step=manifest_load_error error={type(exc).__name__}")
        self.log.write(
            f"step=manifest_loaded rows={self.manifest_rows} hashes={len(self.known_hashes)}"
        )

    def append_manifest(self, sha: str, size: int, status: int, ctype: str,
                        final_url: str, local_path: str) -> None:
        values = {
            "sha256": sha,
            "bytes": size,
            "http_status": status,
            "content_type": ctype,
            "source": "browser_lazy",
            "final_url": final_url,
            "local_path": local_path,
        }
        new_file = not self.manifest_path.exists() or self.manifest_path.stat().st_size == 0
        prefix = ""
        if not new_file:
            try:
                with self.manifest_path.open("rb") as handle:
                    handle.seek(-1, os.SEEK_END)
                    if handle.read(1) != b"\n":
                        prefix = "\n"
            except OSError:
                prefix = "\n"
        try:
            with self.manifest_path.open("a", encoding="utf-8") as handle:
                if new_file:
                    handle.write("\t".join(self.manifest_columns) + "\n")
                elif prefix:
                    handle.write(prefix)
                handle.write(
                    "\t".join(tsv_safe(values.get(column, "")) for column in self.manifest_columns)
                    + "\n"
                )
            self.manifest_rows += 1
        except OSError as exc:
            self.counters["errors"] += 1
            self.log.write(f"step=manifest_append_error error={type(exc).__name__}")

    def header(self, response, name: str) -> str:
        try:
            headers = response.headers
        except Exception:
            return ""
        for key, value in headers.items():
            if key.lower() == name:
                return value or ""
        return ""

    def save_js(self, body: bytes, status: int, ctype: str, url: str) -> None:
        sha = hashlib.sha256(body).hexdigest()
        if sha in self.known_hashes:
            self.counters["duplicates"] += 1
            return
        parsed = urlsplit(url)
        host = re.sub(r"[^A-Za-z0-9.-]+", "_", (parsed.hostname or self.target).lower())
        host = (host.strip("._-") or self.target)[:80]
        slug = slugify_path(parsed.path)
        name = f"{host}_{slug}_{sha[:12]}.js"
        path = self.raw_dir / name
        if path.exists():
            try:
                existing_sha = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError:
                existing_sha = ""
            if existing_sha == sha:
                self.known_hashes.add(sha)
                self.counters["duplicates_existing"] += 1
                self.log.write(f"step=js_existing sha12={sha[:12]} path=raw_js/{name}")
                return
            name = f"{host}_{slug}_{sha[:12]}_{sha[12:20]}.js"
            path = self.raw_dir / name
            if path.exists():
                self.known_hashes.add(sha)
                self.counters["duplicates_existing"] += 1
                return
        temp = path.with_name(path.name + f".{os.getpid()}.tmp")
        try:
            temp.write_bytes(body)
            os.replace(temp, path)
        except OSError as exc:
            try:
                temp.unlink(missing_ok=True)
            except OSError:
                pass
            self.counters["errors"] += 1
            self.log.write(f"step=js_save_error sha12={sha[:12]} error={type(exc).__name__}")
            return
        self.known_hashes.add(sha)
        self.counters["saved"] += 1
        self.counters["bytes_saved"] += len(body)
        self.append_manifest(sha, len(body), status, ctype, url, f"raw_js/{name}")
        self.log.write(
            f"step=js_saved sha12={sha[:12]} bytes={len(body)} status={status} "
            f"url={safe_url(url)} path=raw_js/{name}"
        )

    def on_response(self, response) -> None:
        if self.closed:
            return
        self.counters["responses"] += 1
        try:
            url = response.url
            parsed = urlsplit(url)
            if parsed.scheme not in {"http", "https"} or not self.in_scope(parsed.hostname):
                return
            ctype = self.header(response, "content-type")
            if "javascript" not in ctype.lower() and not parsed.path.lower().endswith(".js"):
                return
            self.counters["js_candidates"] += 1
            status = response.status
            if status < 200 or status >= 300:
                self.counters["rejected_status"] += 1
                return
            if "text/html" in ctype.lower():
                self.counters["rejected_html"] += 1
                return
            length = self.header(response, "content-length")
            if length:
                try:
                    if int(length) > MAX_BODY_BYTES:
                        self.counters["rejected_large"] += 1
                        self.log.write(f"step=js_skip_large url={safe_url(url)} bytes={length}")
                        return
                except ValueError:
                    pass
            body = response.body()
            if not body:
                self.counters["rejected_empty"] += 1
                return
            if len(body) > MAX_BODY_BYTES:
                self.counters["rejected_large"] += 1
                self.log.write(f"step=js_skip_large url={safe_url(url)} bytes={len(body)}")
                return
            if body[:512].lstrip().lower().startswith(HTML_PREFIXES):
                self.counters["rejected_html"] += 1
                return
            self.save_js(body, status, ctype, url)
        except PlaywrightTimeoutError:
            self.counters["errors"] += 1
            self.log.write(f"step=js_body_timeout url={safe_url(response.url)}")
        except Exception as exc:
            self.counters["errors"] += 1
            self.log.write(
                f"step=js_capture_error url={safe_url(response.url)} "
                f"error={type(exc).__name__}"
            )

    def route_handler(self, route) -> None:
        if self.closed:
            try:
                route.abort()
            except Exception:
                pass
            return
        try:
            request = route.request
            method = request.method.upper()
            url = request.url
            parsed = urlsplit(url)
            if parsed.scheme in {"data", "blob", "about"}:
                route.continue_()
                return
            if parsed.scheme not in {"http", "https"}:
                route.abort()
                return
            if method not in {"GET", "HEAD", "OPTIONS"}:
                self.counters["blocked_methods"] += 1
                if self.counters["blocked_methods"] <= 20:
                    self.log.write(f"step=blocked_method method={method} url={safe_url(url)}")
                route.abort()
                return
            if not self.in_scope(parsed.hostname):
                self.counters["blocked_out_of_scope"] += 1
                host = (parsed.hostname or "").lower()
                if host:
                    self.blocked_hosts.add(host)
                if self.counters["blocked_out_of_scope"] <= 20:
                    self.log.write(f"step=blocked_scope url={safe_url(url)}")
                route.abort()
                return
            route.continue_()
        except Exception as exc:
            self.counters["errors"] += 1
            self.log.write(f"step=route_error error={type(exc).__name__}")
            try:
                route.abort()
            except Exception:
                pass

    def settle(self, page, timeout: int = SETTLE_TIMEOUT_MS) -> None:
        try:
            page.wait_for_load_state("networkidle", timeout=timeout)
        except PlaywrightTimeoutError:
            pass
        except Exception:
            return
        try:
            page.wait_for_timeout(400)
        except Exception:
            pass

    def scroll(self, page) -> None:
        try:
            page.evaluate("window.scrollTo(0, 0)")
            page.wait_for_timeout(200)
        except Exception:
            return
        for _ in range(MAX_SCROLL_STEPS):
            try:
                page.evaluate(
                    "window.scrollBy(0, Math.max(window.innerHeight * 0.9, 500))"
                )
                page.wait_for_timeout(250)
                at_bottom = page.evaluate(
                    "(window.scrollY + window.innerHeight) >= "
                    "(document.documentElement.scrollHeight - 4)"
                )
            except Exception:
                break
            if at_bottom:
                break
        try:
            page.wait_for_timeout(500)
        except Exception:
            pass

    def collect_links(self, page):
        try:
            items = page.eval_on_selector_all(
                "a[href]",
                "els => els.map(e => ({href: e.href, download: e.hasAttribute('download')}))",
            )
        except Exception as exc:
            self.log.write(f"step=link_scan_error error={type(exc).__name__}")
            return []
        page_origin = origin_key(page.url)
        links = []
        seen = set()
        for item in items:
            if item.get("download"):
                continue
            href = item.get("href") or ""
            if not href.startswith(("http://", "https://")):
                continue
            parsed = urlsplit(href)
            if origin_key(href) != page_origin:
                continue
            if not self.in_scope(parsed.hostname):
                continue
            if os.path.splitext(parsed.path.lower())[1] in SKIP_EXTENSIONS:
                continue
            target_text = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            if DENY_URL.search(target_text):
                continue
            normalized = normalize_url(href)
            if normalized in seen:
                continue
            seen.add(normalized)
            links.append(href)
        return links

    def enqueue(self, links) -> None:
        added = 0
        for href in links:
            normalized = normalize_url(href)
            if normalized in self.visited or normalized in self.queued:
                continue
            if len(self.queue) >= MAX_QUEUE:
                break
            self.queue.append(href)
            self.queued.add(normalized)
            added += 1
        if added:
            self.log.write(f"step=links_enqueued count={added} queue={len(self.queue)}")

    def safe_control(self, info) -> bool:
        if info.get("clicked") or not info.get("visible") or info.get("disabled"):
            return False
        if info.get("inForm"):
            return False
        if info.get("tag") == "a":
            href = (info.get("href") or "").strip()
            if href and not href.startswith("#"):
                return False
        if info.get("type") in {"submit", "reset", "image", "file"}:
            return False
        text = (info.get("text") or "").strip()
        if DENY_TEXT.search(text):
            return False
        action = (info.get("action") or "").strip()
        if DENY_TEXT.search(action) or DENY_URL.search(action):
            return False
        if info.get("role") == "tab" or info.get("tag") == "summary":
            return True
        if info.get("expanded") in {"true", "false"}:
            return True
        return bool(ALLOW_TEXT.search(text))

    def click_controls(self, page, budget: int) -> int:
        try:
            controls = page.evaluate(CONTROL_JS)
        except Exception as exc:
            self.log.write(f"step=control_scan_error error={type(exc).__name__}")
            return 0
        clicks = 0
        for info in controls:
            if clicks >= budget:
                break
            if not self.safe_control(info):
                continue
            control_id = info.get("id")
            if not control_id:
                continue
            try:
                page.evaluate(
                    "(id) => { for (const el of document.querySelectorAll('[data-humus-id]')) "
                    "{ if (el.getAttribute('data-humus-id') === id) "
                    "{ el.setAttribute('data-humus-clicked', '1'); break; } } }",
                    control_id,
                )
                locator = page.locator(f'[data-humus-id="{control_id}"]')
                if locator.count() == 0:
                    continue
                locator.first.click(timeout=3000, no_wait_after=True)
                clicks += 1
                self.counters["clicks"] += 1
                self.log.write(
                    f"step=ui_click tag={info.get('tag')} role={info.get('role')} "
                    f"text={tsv_safe(info.get('text', ''))[:60]}"
                )
                page.wait_for_timeout(500)
                self.settle(page, timeout=4000)
                self.scroll(page)
            except Exception as exc:
                self.counters["click_errors"] += 1
                self.log.write(
                    f"step=ui_click_error text={tsv_safe(info.get('text', ''))[:60]} "
                    f"error={type(exc).__name__}"
                )
        return clicks

    def on_new_page(self, new_page) -> None:
        if new_page is self.page:
            return
        try:
            new_page.on("response", self.on_response)
        except Exception:
            pass
        self.popups.append(new_page)
        self.counters["popups"] += 1
        self.log.write(f"step=popup_opened url={safe_url(new_page.url)}")

    def process_popups(self) -> None:
        while self.popups:
            popup = self.popups.pop(0)
            if self.popups_processed >= MAX_POPUPS:
                try:
                    popup.close()
                except Exception:
                    pass
                continue
            self.popups_processed += 1
            try:
                popup.wait_for_load_state("domcontentloaded", timeout=10_000)
            except Exception:
                pass
            try:
                self.settle(popup, timeout=4000)
                self.scroll(popup)
                self.click_controls(popup, 1)
            except Exception as exc:
                self.log.write(f"step=popup_error error={type(exc).__name__}")
            finally:
                try:
                    popup.close()
                except Exception:
                    pass

    def goto(self, url: str) -> bool:
        try:
            self.page.goto(url, wait_until="domcontentloaded", timeout=NAV_TIMEOUT_MS)
            return True
        except PlaywrightTimeoutError:
            if self.page.url.startswith(("http://", "https://")):
                self.counters["nav_timeouts"] += 1
                self.log.write(f"step=nav_timeout_continue url={safe_url(url)}")
                return True
            self.counters["nav_timeouts"] += 1
            self.log.write(f"step=nav_timeout url={safe_url(url)}")
            return False
        except Exception as exc:
            self.counters["nav_errors"] += 1
            self.log.write(f"step=nav_error url={safe_url(url)} error={type(exc).__name__}")
            return False

    def log_summary(self) -> None:
        c = self.counters
        self.log.write(
            "step=done "
            f"pages={self.pages_visited} responses={c['responses']} "
            f"js_candidates={c['js_candidates']} saved={c['saved']} "
            f"duplicates={c['duplicates']} duplicates_existing={c['duplicates_existing']} "
            f"rejected_html={c['rejected_html']} rejected_empty={c['rejected_empty']} "
            f"rejected_status={c['rejected_status']} rejected_large={c['rejected_large']} "
            f"errors={c['errors']} bytes_saved={c['bytes_saved']} "
            f"manifest_rows={self.manifest_rows} known_hashes={len(self.known_hashes)} "
            f"clicks={c['clicks']} popups={c['popups']} "
            f"blocked_methods={c['blocked_methods']} "
            f"blocked_out_of_scope={c['blocked_out_of_scope']} "
            f"nav_errors={c['nav_errors']} nav_timeouts={c['nav_timeouts']}"
        )
        if self.blocked_hosts:
            sample = ",".join(sorted(self.blocked_hosts)[:10])
            self.log.write(
                f"step=blocked_hosts count={len(self.blocked_hosts)} sample={sample}"
            )

    def print_summary(self) -> None:
        c = self.counters
        print(
            f"target={self.target} pages={self.pages_visited} new_js={c['saved']} "
            f"duplicates={c['duplicates'] + c['duplicates_existing']} "
            f"manifest_rows={self.manifest_rows} bytes_saved={c['bytes_saved']}"
        )
        print(f"log={self.log_path}")
        print(f"manifest={self.manifest_path}")

    def run(self) -> int:
        self.init_dirs()
        self.log.write(
            f"phase=01b skill=js-browser-discover target={self.target} step=start "
            f"headless={str(self.headless).lower()} max_pages={self.max_pages} "
            f"workspace={self.workspace}"
        )
        self.load_manifest()
        status = 0
        try:
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(
                    headless=self.headless, args=["--disable-dev-shm-usage"]
                )
                context = browser.new_context(
                    user_agent=USER_AGENT,
                    viewport={"width": 1440, "height": 900},
                    locale="en-US",
                    service_workers="block",
                    accept_downloads=False,
                    ignore_https_errors=False,
                )
                context.set_default_timeout(15_000)
                context.set_default_navigation_timeout(NAV_TIMEOUT_MS)
                self.context = context
                self.page = context.new_page()
                self.page.on("response", self.on_response)
                context.on("page", self.on_new_page)
                context.route("**/*", self.route_handler)

                self.queue.append(self.base_url)
                self.queued.add(normalize_url(self.base_url))

                while self.queue and self.pages_visited < self.max_pages:
                    url = self.queue.popleft()
                    requested = normalize_url(url)
                    if requested in self.visited:
                        continue
                    if not self.goto(url):
                        continue
                    actual = normalize_url(self.page.url)
                    self.visited.add(requested)
                    self.visited.add(actual)
                    self.queued.add(actual)
                    self.pages_visited += 1
                    self.log.write(
                        f"step=page_visit n={self.pages_visited} url={safe_url(self.page.url)}"
                    )
                    self.settle(self.page)
                    self.scroll(self.page)
                    self.enqueue(self.collect_links(self.page))
                    self.click_controls(self.page, MAX_CLICKS_PER_PAGE)

                    current = normalize_url(self.page.url)
                    if current not in self.visited:
                        if (
                            self.pages_visited < self.max_pages
                            and self.in_scope(urlsplit(self.page.url).hostname)
                        ):
                            self.visited.add(current)
                            self.pages_visited += 1
                            self.log.write(
                                f"step=page_visit_click n={self.pages_visited} "
                                f"url={safe_url(self.page.url)}"
                            )
                            self.settle(self.page)
                            self.scroll(self.page)
                            self.enqueue(self.collect_links(self.page))
                        else:
                            self.log.write(
                                f"step=page_click_out_of_budget url={safe_url(self.page.url)}"
                            )
                    self.enqueue(self.collect_links(self.page))
                    self.process_popups()
                    try:
                        self.page.wait_for_timeout(400)
                    except Exception:
                        pass

                self.process_popups()
                context.close()
                browser.close()
        except Exception as exc:
            status = 3
            self.counters["errors"] += 1
            self.log.write(
                f"step=fatal error={type(exc).__name__} detail={tsv_safe(str(exc))[:300]}"
            )
        finally:
            if status == 0 and self.pages_visited == 0:
                status = 3
                self.log.write("step=no_pages_visited")
            self.closed = True
            self.log_summary()
            self.log.close()
        return status


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Capture runtime and lazy-loaded JavaScript with Playwright."
    )
    parser.add_argument("--target", required=True, help="authorized domain, e.g. example.com")
    parser.add_argument(
        "--workspace",
        default=None,
        help="workspace/<target> directory (default: workspace/<target>)",
    )
    parser.add_argument(
        "--headless",
        nargs="?",
        const=True,
        default=True,
        type=parse_bool,
        help="run headless (default true; use --headless false to watch)",
    )
    parser.add_argument(
        "--no-headless", dest="headless", action="store_false", help="show the browser"
    )
    parser.add_argument(
        "--max-pages", type=positive_int, default=15, help="maximum pages to visit (default 15)"
    )
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        target = normalize_target(args.target)
    except ValueError as exc:
        parser.error(str(exc))
    workspace_arg = args.workspace or str(Path("workspace") / target)
    try:
        workspace = resolve_workspace(workspace_arg, target)
    except ValueError as exc:
        parser.error(str(exc))
    capture = Capture(target, workspace, args.headless, args.max_pages)
    status = capture.run()
    capture.print_summary()
    return status


if __name__ == "__main__":
    raise SystemExit(main())
