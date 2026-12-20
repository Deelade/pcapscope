"""Command line interface for pcapscope."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .engine import scan_path
from .formats import FORMATS, format_rules_text, render
from .models import PcapError, SEVERITIES


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pcapscope",
        description="Offline analyzer for classic pcap capture files.",
    )
    parser.add_argument(
        "--version", action="version", version=f"pcapscope {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser(
        "analyze", help="analyze a classic pcap file and report findings"
    )
    analyze.add_argument("file", help="path to a classic .pcap file (Ethernet link type)")
    analyze.add_argument(
        "--format",
        choices=FORMATS,
        default="text",
        help="report format (default: text)",
    )
    analyze.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="medium",
        help="lowest severity to include and fail on (default: medium)",
    )
    analyze.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help="write the report to FILE instead of stdout",
    )

    subparsers.add_parser("rules", help="list all detection rules")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        sys.stdout.write(format_rules_text())
        return 0

    if args.command == "analyze":
        try:
            result = scan_path(args.file, args.min_severity)
        except PcapError as exc:
            print(f"pcapscope: error: {exc}", file=sys.stderr)
            return 2

        report = render(result, args.format)
        if args.output:
            try:
                Path(args.output).write_text(report, encoding="utf-8")
            except OSError as exc:
                print(
                    f"pcapscope: error: cannot write {args.output}: "
                    f"{exc.strerror or exc}",
                    file=sys.stderr,
                )
                return 2
        else:
            sys.stdout.write(report)

        return 1 if result.findings else 0

    parser.error(f"unknown command: {args.command}")  # pragma: no cover
    return 2
