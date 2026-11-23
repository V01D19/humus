#!/usr/bin/env python3
"""Static DOM XSS sink/source scanner for Humus skill 04d-xss-dom.

Local only: reads JavaScript files already collected under
``workspace/<target>/analyzed/`` (Phase 02 output) and reports every
dangerous sink and every tainted-source read it can match with regexes.
It makes NO network requests, executes NO JavaScript, and prints only
counts and file:line references -- never a full file, cookie, token,
or secret value. Snippets are truncated to 160 characters.

Outputs (mode 0600, under the caller's --out-dir):
  sinks.tsv    one row per sink/source/guard match
  summary.json counts per pattern, per file, and totals

Patterns cover the SKILL.md sink/source/guard tables, including Rails
helpers, framework dangerous APIs, JSON-in-script bootstrap keys,
DOM-clobber elements, and prototype-pollution gadget leads. A pattern
match is a review lead, not a finding: dm.3 must trace the flow and
dm.4 must prove execution with a canary.

Exit codes: 0 matches found, 1 no matches, 2 usage/validation error.
"""

import argparse
import json
import os
import re
import sys

SKILL = "xss-dom"
MAX_SNIPPET = 160
MAX_FILE_BYTES = 10 * 1024 * 1024
TARGET_RE = re.compile(r"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$")

# (kind, label, regex) -- keep in sync with SKILL.md dm.2 tables.
SINKS = (
    ("sink", "innerHTML", re.compile(r"\.innerHTML\s*\+?=")),
    ("sink", "outerHTML", re.compile(r"\.outerHTML\s*\+?=")),
    ("sink", "document.write", re.compile(r"document\.(?:write|writeln)\s*\(")),
    ("sink", "insertAdjacentHTML", re.compile(r"\.insertAdjacentHTML\s*\(")),
    ("sink", "eval", re.compile(r"(?<![\w$.])eval\s*\(")),
    ("sink", "Function", re.compile(r"new\s+Function\s*\(")),
    ("sink", "setTimeout-string", re.compile(r"setTimeout\s*\(\s*['\"]")),
    ("sink", "setInterval-string", re.compile(r"setInterval\s*\(\s*['\"]")),
    ("sink", "dangerouslySetInnerHTML", re.compile(r"dangerouslySetInnerHTML")),
    ("sink", "v-html", re.compile(r"v-html\s*=")),
    ("sink", "jquery-html", re.compile(r"\.\s*html\s*\(\s*[^)]")),
    ("sink", "jquery-append", re.compile(r"\.\s*append\s*\(\s*[^)]")),
    ("sink", "jquery-parse-html", re.compile(r"\.\s*parseHTML\s*\(|jQuery\.globalEval\s*\(")),
    ("sink", "script-src", re.compile(r"\.src\s*=\s*[^;]{0,80}")),
    ("sink", "location-assign", re.compile(r"(?:location\s*=\s*|location\.href\s*=|location\.replace\s*\()")),
    ("sink", "window.open", re.compile(r"window\.open\s*\(")),
    ("sink", "srcdoc", re.compile(r"\.srcdoc\s*=")),
    ("sink", "setHTMLUnsafe", re.compile(r"setHTMLUnsafe\s*\(")),
    ("sink", "createElement-script", re.compile(r"createElement\s*\(\s*['\"]script['\"]")),
    ("sink", "setAttribute-url", re.compile(r"setAttribute\s*\(\s*['\"](?:href|src|srcdoc|action|formaction)['\"]")),
    ("sink", "props-spread", re.compile(r"\{\s*\.\.\.\w+\s*\}")),
    ("sink", "svelte-html", re.compile(r"\{@html")),
    ("sink", "angular-bypass", re.compile(r"bypassSecurityTrust(?:Html|Script|Url|ResourceUrl|Style)\s*\(")),
    ("sink", "astro-set-html", re.compile(r"\bset:html\b")),
    ("sink", "vue-dynamic-is", re.compile(r":is\s*=")),
    ("sink", "lit-unsafe-html", re.compile(r"unsafeHTML\s*\(")),
    ("sink", "angularjs-ng-app", re.compile(r"\bng-app\b|ng-controller|angular(?:\.min)?\.js")),
    ("sink", "angularjs-bind-html", re.compile(r"ng-bind-html|\$sce\.trustAsHtml|\$compile\s*\(")),
    ("sink", "rails-html-safe", re.compile(r"\.html_safe\b")),
    ("sink", "rails-raw", re.compile(r"(?<![\w$.])raw\s*\(")),
    ("sink", "rails-translate", re.compile(r"(?:\btranslate\s*\(|\bI18n\.t\s*\()")),
    ("sink", "json-in-script", re.compile(r"__(?:INITIAL_STATE|NEXT_DATA|NUXT|APOLLO_STATE)__|application/ld\+json")),
    ("sink", "dom-clobber-id", re.compile(r"<(?:a|form|img|iframe|embed|object)[^>]*\b(?:id|name)\s*=")),
    ("sink", "proto-pollution-key", re.compile(r"__proto__|constructor\s*\[\s*['\"]prototype['\"]")),
    ("sink", "lodash-template", re.compile(r"_\.template\s*\(")),
    ("sink", "ga-hitCallback", re.compile(r"\bhitCallback\s*:")),
    ("sink", "dompurify-config", re.compile(r"ALLOWED_ATTR\s*:|DOMPurify\.sanitize\s*\([^)]*ALLOWED_ATTR")),
    ("sink", "merge-assign", re.compile(r"\b(?:Object\.assign|_\.(?:merge|extend|defaultsDeep|cloneDeep)|deepmerge)\s*\(")),
)

SOURCES = (
    ("source", "location.hash", re.compile(r"location\.hash")),
    ("source", "location.search", re.compile(r"location\.search")),
    ("source", "location.href", re.compile(r"location\.href")),
    ("source", "location.pathname", re.compile(r"location\.pathname")),
    ("source", "document.URL", re.compile(r"document\.URL")),
    ("source", "document.location", re.compile(r"document\.location")),
    ("source", "window.location", re.compile(r"window\.location")),
    ("source", "document.referrer", re.compile(r"document\.referrer")),
    ("source", "document.baseURI", re.compile(r"document\.baseURI")),
    ("source", "URLSearchParams", re.compile(r"new\s+URLSearchParams\s*\(")),
    ("source", "localStorage-read", re.compile(r"localStorage\.(?:getItem|__proto__)\s*\(")),
    ("source", "sessionStorage-read", re.compile(r"sessionStorage\.getItem\s*\(")),
    ("source", "window.name", re.compile(r"window\.name")),
)

GUARDS = (
    ("guard", "DOMPurify.sanitize", re.compile(r"DOMPurify\.sanitize\s*\(")),
    ("guard", "textContent", re.compile(r"\.textContent\s*=")),
    ("guard", "encodeURIComponent", re.compile(r"encodeURIComponent\s*\(")),
    ("guard", "sanitize-html", re.compile(r"sanitizeHtml\s*\(")),
    ("guard", "json-u003c-escape", re.compile(r"\\u003c")),
    ("guard", "serialize-javascript", re.compile(r"serialize-javascript|serializeJavascript")),
)

PATTERNS = SINKS + SOURCES + GUARDS
SECRET_RE = re.compile(
    r"(api[_-]?key|secret|password|token|bearer|cookie)\s*[:=]\s*['\"][^'\"]{8,}['\"]",
    re.IGNORECASE,
)


def valid_target(value):
    return bool(value) and bool(TARGET_RE.match(value)) and ".." not in value


def redact(snippet):
    """Blank values that look like a credential assignment; keep structure."""
    return SECRET_RE.sub(r"\1=<redacted>", snippet)


def scan_file(path, rel):
    rows = []
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            for lineno, line in enumerate(fh, 1):
                stripped = line.rstrip("\n")
                if len(stripped) > 2000:
                    stripped = stripped[:2000]
                for kind, label, pattern in PATTERNS:
                    if pattern.search(stripped):
                        rows.append(
                            {
                                "file": rel,
                                "line": lineno,
                                "kind": kind,
                                "pattern": label,
                                "snippet": redact(stripped.strip()[:MAX_SNIPPET]),
                            }
                        )
    except OSError as exc:
        print(f"sink_scan: cannot read {rel}: {exc}", file=sys.stderr)
    return rows


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Local-only DOM XSS sink/source scanner (no requests)."
    )
    parser.add_argument("--target", required=True, help="lowercase hostname")
    parser.add_argument("--js-dir", required=True,
                        help="directory of Phase 02 analyzed JS, e.g. "
                             "workspace/<target>/analyzed")
    parser.add_argument("--out-dir", required=True,
                        help="output dir, e.g. workspace/<target>/analyzed/xss-dom")
    parser.add_argument("--max-files", type=int, default=500,
                        help="max JS files scanned (default 500)")
    args = parser.parse_args(argv)

    if not valid_target(args.target):
        parser.error("invalid --target: lowercase hostname only, no /, .., or whitespace")
    if args.max_files < 1:
        parser.error("--max-files must be >= 1")
    if not os.path.isdir(args.js_dir):
        print(f"sink_scan: js dir not found: {args.js_dir}", file=sys.stderr)
        return 2

    os.makedirs(args.out_dir, mode=0o700, exist_ok=True)

    js_files = []
    for root, _dirs, files in os.walk(args.js_dir):
        for name in sorted(files):
            if name.endswith((".js", ".jsx", ".ts", ".tsx", ".mjs", ".vue")):
                path = os.path.join(root, name)
                try:
                    if os.path.getsize(path) <= MAX_FILE_BYTES:
                        js_files.append(path)
                except OSError:
                    continue
        if len(js_files) >= args.max_files:
            break
    js_files = js_files[: args.max_files]

    rows = []
    for path in js_files:
        rel = os.path.relpath(path, args.js_dir)
        rows.extend(scan_file(path, rel))

    sinks_path = os.path.join(args.out_dir, "sinks.tsv")
    summary_path = os.path.join(args.out_dir, "summary.json")
    with open(sinks_path, "w", encoding="utf-8") as fh:
        os.chmod(sinks_path, 0o600)
        fh.write("file\tline\tkind\tpattern\tsnippet\n")
        for row in rows:
            snippet = row["snippet"].replace("\t", " ").replace("\n", " ")
            fh.write(f"{row['file']}\t{row['line']}\t{row['kind']}\t"
                     f"{row['pattern']}\t{snippet}\n")

    by_pattern, by_kind, by_file = {}, {}, {}
    for row in rows:
        by_pattern[row["pattern"]] = by_pattern.get(row["pattern"], 0) + 1
        by_kind[row["kind"]] = by_kind.get(row["kind"], 0) + 1
        by_file[row["file"]] = by_file.get(row["file"], 0) + 1
    summary = {
        "skill": SKILL,
        "target": args.target,
        "files_scanned": len(js_files),
        "matches": len(rows),
        "by_kind": by_kind,
        "by_pattern": by_pattern,
        "by_file": by_file,
    }
    with open(summary_path, "w", encoding="utf-8") as fh:
        os.chmod(summary_path, 0o600)
        json.dump(summary, fh, indent=2, sort_keys=True)
        fh.write("\n")

    print(f"files_scanned={len(js_files)} matches={len(rows)} "
          f"sinks={by_kind.get('sink', 0)} sources={by_kind.get('source', 0)} "
          f"guards={by_kind.get('guard', 0)}")
    print(f"out={sinks_path}")
    return 0 if rows else 1


if __name__ == "__main__":
    sys.exit(main())
