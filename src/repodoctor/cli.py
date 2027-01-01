from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .report import to_json, to_sarif, to_text
from .scanner import scan_repository

SEVERITY = {"low": 1, "medium": 2, "high": 3}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="repodoctor",
        description="Read-only repository hygiene diagnostics.",
    )
    parser.add_argument("path", nargs="?", default=".", help="Repository directory (default: current directory)")
    parser.add_argument("--config", help="Path to a .repodoctor.toml configuration file")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--output", help="Write report to this path instead of stdout")
    parser.add_argument(
        "--fail-on", choices=("high", "medium", "low", "never"), default="high",
        help="Exit 1 when findings at or above this severity exist (default: high)",
    )
    parser.add_argument(
        "--large-file-mb", type=int, default=None,
        help="Override the configured large-file threshold in MiB (default: 10)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.large_file_mb is not None and args.large_file_mb < 1:
        print("error: --large-file-mb must be at least 1", file=sys.stderr)
        return 2
    try:
        result = scan_repository(args.path, args.large_file_mb, args.config)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    rendered = {"text": to_text, "json": to_json, "sarif": to_sarif}[args.format](result)
    if args.output:
        try:
            output = Path(args.output).expanduser()
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(rendered, encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write report: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(rendered)

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY[args.fail_on]
    return 1 if any(SEVERITY[f.severity] >= threshold for f in result.findings) else 0
