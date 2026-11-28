#!/usr/bin/env python3
"""Python entry point mirroring ``update.sh`` (fetch -> process -> index -> learn)."""

from __future__ import annotations

import argparse
import subprocess
import sys
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the offline writeup pipeline.")
    parser.add_argument(
        "command", nargs="?", default="all", choices=["fetch", "process", "index", "learn", "all"]
    )
    parser.add_argument("--root", default=None)
    parser.add_argument("--screen", action="store_true")
    args = parser.parse_args()

    stages = (
        ["fetch", "process", "index", "learn"]
        if args.command == "all"
        else [args.command]
    )
    for stage in stages:
        command = [sys.executable, str(SCRIPT_DIR / f"{stage}.py")]
        if args.root:
            command += ["--root", args.root]
        if args.screen and stage == "process":
            command.append("--screen")
        completed = subprocess.run(command)
        if completed.returncode != 0:
            return completed.returncode
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
