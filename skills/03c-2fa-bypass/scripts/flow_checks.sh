#!/usr/bin/env bash
# Bounded 2FA flow checks for authorized bug bounty / pentest targets.
#
# Read-only checks: direct post-2FA access with and without a pre-2FA cookie,
# Referer spoof, X-Forwarded-For trust, older API versions, backup-code CORS,
# and frame headers. The resend check is opt-in, capped at 5 sends, and only
# records status/length/digit-token counts.
#
#   bash flow_checks.sh --base http://target --out workspace/t/analyzed/2fa-bypass/flow \
#     --path /dashboard --cookie-file workspace/t/auth/a.env --referer /login/2fa
set -uo pipefail
export LC_ALL=C

BASE_URL=""
OUT=""
COOKIE=""
COOKIE_FILE=""
REFERER_PATH="/login/2fa"
VERSIONS=""
RESEND_URL=""
RESEND_COUNT=0
BACKUP_URL=""
FRAME_PATH=""
ALLOW_RESEND=0
INSECURE=0
RATE=1.0
PATHS=()

usage() {
  sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --base) BASE_URL="${2%/}"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --path) PATHS+=("$2"); shift 2 ;;
    --cookie) COOKIE="$2"; shift 2 ;;
    --cookie-file) COOKIE_FILE="$2"; shift 2 ;;
    --referer) REFERER_PATH="$2"; shift 2 ;;
    --versions) VERSIONS="$2"; shift 2 ;;
    --resend-url) RESEND_URL="$2"; shift 2 ;;
    --resend-count) RESEND_COUNT="$2"; shift 2 ;;
    --backup-url) BACKUP_URL="$2"; shift 2 ;;
    --frame-path) FRAME_PATH="$2"; shift 2 ;;
    --allow-resend) ALLOW_RESEND=1; shift ;;
    --insecure) INSECURE=1; shift ;;
    --rate) RATE="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$BASE_URL" ] || [ -z "$OUT" ]; then
  usage >&2
  exit 2
fi
case "$BASE_URL" in
  http://*|https://*) ;;
  *) echo "ERROR: --base must be http:// or https://" >&2; exit 2 ;;
esac
if [ "${#PATHS[@]}" -eq 0 ]; then
  PATHS=("/dashboard")
fi
if [ "${#PATHS[@]}" -gt 4 ]; then
  echo "ERROR: at most 4 --path values" >&2
  exit 2
fi
if [ -n "$RESEND_URL" ] && [ "$ALLOW_RESEND" -ne 1 ]; then
  echo "ERROR: resend check requires --allow-resend (SMS/email cost and spam risk)" >&2
  exit 2
fi
if [ "$RESEND_COUNT" -gt 5 ]; then
  echo "ERROR: --resend-count is capped at 5" >&2
  exit 2
fi
if [ "$RESEND_COUNT" -lt 0 ]; then
  echo "ERROR: --resend-count must be non-negative" >&2
  exit 2
fi

if [ -z "$COOKIE" ] && [ -n "$COOKIE_FILE" ]; then
  if [ ! -r "$COOKIE_FILE" ]; then
    echo "ERROR: cannot read --cookie-file" >&2
    exit 2
  fi
  COOKIE="$(sed -n 's/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}COOKIE_HEADER=//p' "$COOKIE_FILE" \
    | head -n 1 | sed -e "s/^'//" -e "s/'$//" -e 's/^"//' -e 's/"$//')"
  if [ -z "$COOKIE" ]; then
    echo "ERROR: no COOKIE_HEADER in --cookie-file" >&2
    exit 2
  fi
fi

mkdir -p "$OUT" || exit 2
TSV="$OUT/flow-checks.tsv"
TMP="$(mktemp -d "${TMPDIR:-/tmp}/humus-2fa.XXXXXX")" || exit 2
trap 'rm -rf "$TMP"' EXIT

umask 077
printf '%s\n' \
  $'check\tmethod\tpath\tstatus\tlength\tsha\tlocation\tcookies\tacao\tframe\tdigits\tnote' \
  > "$TSV"
chmod 600 "$TSV"

CURL_ARGS=(-sS --max-time 20 --path-as-is)
if [ "$INSECURE" -eq 1 ]; then
  CURL_ARGS+=(-k)
fi

digits() {
  grep -aoE '(^|[^0-9])[0-9]{4,8}([^0-9]|$)' "$1" 2>/dev/null | wc -l | tr -d ' '
}

loc_flag() {
  if grep -qi '^location:' "$1"; then printf '1'; else printf '0'; fi
}

loc_len() {
  grep -i '^location:' "$1" 2>/dev/null | head -n 1 \
    | sed -e 's/^[^:]*:[[:space:]]*//' -e 's/\r$//' | wc -c | tr -d ' '
}

cookie_count() {
  grep -ci '^set-cookie:' "$1" 2>/dev/null | tr -d ' '
}

acao_class() {
  local value
  value="$(grep -i '^access-control-allow-origin:' "$1" 2>/dev/null | head -n 1 \
    | sed -e 's/^[^:]*:[[:space:]]*//' -e 's/[[:space:]\r]//g')"
  if [ -z "$value" ]; then printf '-'
  elif [ "$value" = "*" ]; then printf 'star'
  else printf 'present'
  fi
}

frame_class() {
  local csp
  if grep -qi '^x-frame-options:' "$1" 2>/dev/null; then
    printf 'yes'
    return
  fi
  csp="$(grep -i '^content-security-policy:' "$1" 2>/dev/null | grep -ci 'frame-ancestors')"
  if [ "${csp:-0}" -gt 0 ]; then printf 'yes'; else printf 'no'; fi
}

SLEEP="$(awk -v r="$RATE" 'BEGIN{ if (r > 0) printf "%.3f", 1/r; else print 0 }')"

request() {
  local check="$1" method="$2" path="$3" note="$4"; shift 4
  local body="$TMP/body" hdr="$TMP/hdr" code
  : > "$body"
  : > "$hdr"
  code="$(curl "${CURL_ARGS[@]}" -o "$body" -D "$hdr" -w '%{http_code}' \
    -X "$method" "$BASE_URL$path" "$@" 2>&1)" || code="000"
  code="$(printf '%s' "$code" | tail -n 1 | tr -cd '0-9')"
  [ -n "$code" ] || code="000"
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$check" "$method" "$path" "$code" \
    "$(wc -c < "$body" | tr -d ' ')" \
    "$(sha256sum "$body" 2>/dev/null | cut -c1-12)" \
    "$(loc_flag "$hdr")" \
    "$(cookie_count "$hdr")" \
    "$(acao_class "$hdr")" \
    "$(frame_class "$hdr")" \
    "$(digits "$body")" \
    "$note" >> "$TSV"
  if [ "$SLEEP" != "0" ]; then sleep "$SLEEP"; fi
}

for path in "${PATHS[@]}"; do
  request "direct-anon" GET "$path" "no cookie"
  if [ -n "$COOKIE" ]; then
    request "direct-cookie" GET "$path" "pre-2FA cookie" -H "Cookie: $COOKIE"
    request "referer" GET "$path" "Referer=$REFERER_PATH" \
      -H "Cookie: $COOKIE" -H "Referer: $BASE_URL$REFERER_PATH"
    request "xff" GET "$path" "X-Forwarded-For=127.0.0.1" \
      -H "Cookie: $COOKIE" -H "X-Forwarded-For: 127.0.0.1"
  fi
done

if [ -n "$VERSIONS" ]; then
  for version in ${VERSIONS//,/ }; do
    for path in "${PATHS[@]}"; do
      if printf '%s' "$path" | grep -qE '/v[0-9]+/'; then
        target_path="$(printf '%s' "$path" | sed -E "s#/v[0-9]+/#/$version/#")"
      else
        target_path="/$version$path"
      fi
      if [ -n "$COOKIE" ]; then
        request "version-$version" GET "$target_path" "downgrade from $path" -H "Cookie: $COOKIE"
      else
        request "version-$version" GET "$target_path" "downgrade from $path"
      fi
    done
  done
fi

if [ -n "$BACKUP_URL" ] && [ -n "$COOKIE" ]; then
  request "backup-cors" GET "$BACKUP_URL" "read-only header check" -H "Cookie: $COOKIE"
fi

if [ -n "$FRAME_PATH" ]; then
  if [ -n "$COOKIE" ]; then
    request "frame-headers" GET "$FRAME_PATH" "XFO/CSP check" -H "Cookie: $COOKIE"
  else
    request "frame-headers" GET "$FRAME_PATH" "XFO/CSP check"
  fi
fi

if [ -n "$RESEND_URL" ] && [ "$ALLOW_RESEND" -eq 1 ]; then
  idx=1
  while [ "$idx" -le "$RESEND_COUNT" ]; do
    if [ -n "$COOKIE" ]; then
      request "resend-$idx" POST "$RESEND_URL" "bounded resend" -H "Cookie: $COOKIE"
    else
      request "resend-$idx" POST "$RESEND_URL" "bounded resend"
    fi
    idx=$((idx + 1))
  done
fi

TOTAL=$(($(wc -l < "$TSV") - 1))
LT400=$(awk -F'\t' 'NR>1 && $4 != "000" && $4 ~ /^[0-9]+$/ && $4 < 400' "$TSV" | wc -l | tr -d ' ')
FRAME_MISS=$(awk -F'\t' 'NR>1 && $1=="frame-headers" && $10=="no"' "$TSV" | wc -l | tr -d ' ')
ACAO_STAR=$(awk -F'\t' 'NR>1 && $9=="star"' "$TSV" | wc -l | tr -d ' ')

printf '[2fa-bypass] checks=%s status_lt_400=%s frame_missing=%s acao_star=%s tsv=%s\n' \
  "$TOTAL" "$LT400" "$FRAME_MISS" "$ACAO_STAR" "$TSV" >&2
