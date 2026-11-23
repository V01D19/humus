#!/usr/bin/env bash
# Read-only Wayback CDX lookup for authorized 403 / hidden-route review.
#
# Asks the public CDX API for archived URLs under one in-scope host, keeps the
# path component only (query strings and fragments are dropped before writing),
# removes static assets, deduplicates, and caps the output.
#
#   bash wayback_paths.sh --base https://app.example.com \
#     --out workspace/app.example.com/analyzed/403-bypass/wayback
set -uo pipefail
export LC_ALL=C

BASE_URL=""
HOST=""
OUT=""
LIMIT=2000
PATHS_LIMIT=500
FROM=""
TO=""
CDX_URL="https://web.archive.org/cdx/search/cdx"

usage() {
  sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --base) BASE_URL="${2%/}"; shift 2 ;;
    --host) HOST="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --limit) LIMIT="$2"; shift 2 ;;
    --paths-limit) PATHS_LIMIT="$2"; shift 2 ;;
    --from) FROM="$2"; shift 2 ;;
    --to) TO="$2"; shift 2 ;;
    --cdx-url) CDX_URL="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$OUT" ]; then
  usage >&2
  exit 2
fi
if [ -z "$HOST" ] && [ -n "$BASE_URL" ]; then
  HOST="$(printf '%s' "$BASE_URL" | sed -E 's#^https?://##; s#/.*$##; s#:[0-9]+$##')"
fi
if [ -z "$HOST" ]; then
  echo "ERROR: pass --base or --host" >&2
  exit 2
fi
if ! printf '%s' "$HOST" | grep -Eq '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$'; then
  echo "ERROR: --host must be a lowercase hostname (letters, digits, dots, hyphens)" >&2
  exit 2
fi
case "$LIMIT" in ''|*[!0-9]*) echo "ERROR: --limit must be numeric" >&2; exit 2 ;; esac
case "$PATHS_LIMIT" in ''|*[!0-9]*) echo "ERROR: --paths-limit must be numeric" >&2; exit 2 ;; esac
[ "$LIMIT" -ge 1 ] || { echo "ERROR: --limit must be >= 1" >&2; exit 2; }
[ "$LIMIT" -le 10000 ] || { echo "ERROR: --limit is capped at 10000" >&2; exit 2; }
[ "$PATHS_LIMIT" -ge 1 ] || { echo "ERROR: --paths-limit must be >= 1" >&2; exit 2; }
[ "$PATHS_LIMIT" -le 2000 ] || { echo "ERROR: --paths-limit is capped at 2000" >&2; exit 2; }
case "$CDX_URL" in http://*|https://*) ;; *) echo "ERROR: --cdx-url must be http(s)" >&2; exit 2 ;; esac

mkdir -p "$OUT" || exit 2
RAW="$OUT/cdx-raw.txt"
PATHS="$OUT/wayback-paths.txt"
META="$OUT/wayback-meta.txt"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/humus-wayback.XXXXXX")" || exit 2
trap 'rm -rf "$TMP"' EXIT
umask 077

ARGS=(-sS --max-time 60 -A 'humus-403-bypass/1.0' -G "$CDX_URL"
  --data-urlencode "url=$HOST/*"
  --data 'output=txt'
  --data 'fl=original'
  --data 'collapse=urlkey'
  --data 'filter=statuscode:200'
  --data "limit=$LIMIT")
[ -n "$FROM" ] && ARGS+=(--data "from=$FROM")
[ -n "$TO" ] && ARGS+=(--data "to=$TO")

STATUS="$(curl "${ARGS[@]}" -o "$RAW" -w '%{http_code}' 2>"$TMP/curl.err")" || STATUS="000"
if [ "$STATUS" != "200" ]; then
  echo "ERROR: CDX request failed with status $STATUS" >&2
  sed -n '1,3p' "$TMP/curl.err" >&2 2>/dev/null || true
  exit 1
fi

FETCHED="$(grep -c . "$RAW" 2>/dev/null || true)"
: "${FETCHED:=0}"
if [ "$FETCHED" -eq 0 ]; then
  echo "ERROR: CDX returned no rows" >&2
  exit 1
fi

# Keep paths only. Query strings and fragments are removed before anything is
# written, so archived tokens and identifiers are not persisted.
HOST_RE="${HOST//./\\.}"
grep -iE "^https?://${HOST_RE}([/:]|$)" "$RAW" \
  | sed -e 's#^[Hh][Tt][Tt][Pp][Ss]\{0,1\}://[^/]*##' -e 's/[?#].*$//' \
  | grep '^/' \
  | grep -vE '\.(css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|mp4|mp3|zip|gz|tar|pdf)$' \
  | grep -vE '^/(cdn-cgi|_next/static|static/assets|assets/static)/' \
  | awk 'length($0) >= 2 && length($0) <= 200' \
  | LC_ALL=C sort -u \
  | head -n "$PATHS_LIMIT" > "$PATHS"

UNIQUE="$(grep -c . "$PATHS" 2>/dev/null || true)"
: "${UNIQUE:=0}"

{
  printf 'host=%s\n' "$HOST"
  printf 'cdx_status=%s\n' "$STATUS"
  printf 'fetched_rows=%s\n' "$FETCHED"
  printf 'unique_paths=%s\n' "$UNIQUE"
  printf 'limit=%s\n' "$LIMIT"
  printf 'paths_limit=%s\n' "$PATHS_LIMIT"
  printf 'from=%s\n' "${FROM:-any}"
  printf 'to=%s\n' "${TO:-any}"
  printf 'generated=%s\n' "$(date -u +%FT%TZ)"
} > "$META"

chmod 600 "$RAW" "$PATHS" "$META"
echo "[403-bypass] wayback host=$HOST fetched=$FETCHED paths=$UNIQUE out=$PATHS" >&2

[ "$UNIQUE" -gt 0 ] || exit 1
