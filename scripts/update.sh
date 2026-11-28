#!/usr/bin/env bash
# Offline writeup pipeline. Usage: update.sh [fetch|process|index|learn|all]
# Set HUNTING_ROOT or pass --root DIR to run against an isolated workspace.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${HUNTING_ROOT:-$(cd "$SCRIPT_DIR/.." && pwd)}"
PYTHON="${PYTHON:-python3}"

# Accept --root anywhere on the command line and remove it from stage args.
ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --root)
      ROOT="${2:?--root requires a directory}"
      shift 2
      ;;
    *)
      ARGS+=("$1")
      shift
      ;;
  esac
done
if [[ ${#ARGS[@]} -gt 0 ]]; then
  set -- "${ARGS[@]}"
else
  set --
fi

export HUNTING_ROOT="$ROOT"
command="${1:-all}"
if [[ $# -gt 0 ]]; then shift; fi

run_stage() {
  "$PYTHON" "$SCRIPT_DIR/$1.py" "${@:2}"
}

case "$command" in
  fetch)   run_stage fetch "$@" ;;
  process) run_stage process "$@" ;;
  index)   run_stage index "$@" ;;
  learn)   run_stage learn "$@" ;;
  all)
    run_stage fetch
    run_stage process "$@"
    run_stage index
    run_stage learn
    ;;
  *)
    echo "usage: update.sh [fetch|process|index|learn|all] [--root DIR]" >&2
    exit 3
    ;;
esac
