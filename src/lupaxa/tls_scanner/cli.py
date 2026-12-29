"""Command-line interface for tls-scanner."""

from __future__ import annotations

import argparse
import json
import sys

from lupaxa.tls_scanner.display import render_report, run_with_progress
from lupaxa.tls_scanner.scanner import scan
from lupaxa.tls_scanner.version import __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="tls-scanner")
    parser.add_argument("host", nargs="?")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--accepted", action="store_true", help="show only accepted cipher suites")
    parser.add_argument("--version", action="store_true")
    args = parser.parse_args(argv)
    if args.version:
        print(__version__)
        return 0
    if not args.host:
        parser.print_usage(sys.stderr)
        return 2
    try:
        result = run_with_progress(scan, args.host, port=args.port, timeout=args.timeout, accepted_only=args.accepted)
    except (OSError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, indent=2))
        return 0
    render_report(result)
    return 0
