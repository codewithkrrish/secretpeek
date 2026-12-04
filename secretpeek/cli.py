"""Command-line interface for secretpeek — thin on purpose.

All the real work lives in scanner.py / report.py / rules.py so it can
be tested without spawning a process. This module only parses flags,
wires the config together, and picks the exit code:

- 0 — clean, no secrets found
- 1 — one or more secrets found
- 2 — usage or config error (bad path, bad flag, unreadable allowlist)
"""

from __future__ import annotations

import argparse
import sys

from .allowlist import Allowlist, AllowlistError
from .report import VERSION, format_json, format_sarif, format_text, write_atomic
from .rules import RULES
from .scanner import (
    ScanConfig,
    scan_files,
    scan_path,
    scan_stream,
    staged_files,
)

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretpeek",
        description=(
            "Sweep a folder or git repo for leaked secrets — API keys, "
            "tokens, private keys, passwords hiding in code and config."
        ),
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        help="folder to scan (default: current directory)",
    )
    parser.add_argument(
        "--stdin",
        action="store_true",
        help="read from stdin instead, e.g. git log -p | secretpeek --stdin",
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="scan only files staged in git (git diff --cached)",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="skip paths matching this glob (repeatable)",
    )
    parser.add_argument(
        "--ext",
        action="append",
        default=[],
        metavar=".py",
        help="only scan files with this extension, e.g. --ext .py (repeatable)",
    )
    parser.add_argument(
        "--allowlist",
        metavar="FILE",
        help="allowlist file (default: .secretpeekignore in the scanned folder)",
    )
    parser.add_argument(
        "--allow",
        action="append",
        default=[],
        metavar="RULE",
        help="disable a rule by id, e.g. --allow jwt (repeatable)",
    )
    parser.add_argument(
        "--min-severity",
        choices=["low", "medium", "high"],
        default="low",
        help="only report findings at or above this severity (default: low)",
    )
    parser.add_argument(
        "--max-size",
        type=int,
        default=1_000_000,
        metavar="BYTES",
        help="skip files bigger than this (default: 1000000)",
    )
    parser.add_argument(
        "--no-ignore",
        action="store_true",
        help="don't respect .gitignore",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="print the report as JSON",
    )
    parser.add_argument(
        "--sarif",
        action="store_true",
        help="print the report as SARIF 2.1.0 (for CI code scanning)",
    )
    parser.add_argument(
        "--output",
        metavar="FILE",
        help="write the report to a file instead of stdout (atomic write)",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="only print the summary line",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="print the built-in rules and exit",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {VERSION}",
    )
    return parser


def _fail(message: str) -> int:
    print(f"secretpeek: error: {message}", file=sys.stderr)
    return EXIT_ERROR


def _render(result: ScanResult, args: argparse.Namespace) -> str:
    if args.json:
        return format_json(result)
    if args.sarif:
        return format_sarif(result)
    if args.quiet:
        total = len(result.findings)
        if total == 0:
            return "Clean — no secrets found.\n"
        return (
            f"Found {total} secret(s) in "
            f"{len({f.path for f in result.findings})} file(s).\n"
        )
    return format_text(result)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rule in RULES:
            print(f"{rule.id:<22} {rule.severity:<6} {rule.name}")
        print(f"{'high-entropy-string':<22} {'medium':<6} High-entropy string")
        return EXIT_CLEAN

    if args.json and args.sarif:
        return _fail("--json and --sarif can't be used together")

    unknown_rules = sorted(set(args.allow) - {r.id for r in RULES} - {"high-entropy-string"})
    if unknown_rules:
        return _fail(f"unknown rule(s): {', '.join(unknown_rules)} (see --list-rules)")

    if args.min_severity not in ("low", "medium", "high"):
        return _fail(f"bad --min-severity: {args.min_severity}")

    allowlist: Allowlist | None = None
    allowlist_path = args.allowlist
    if allowlist_path is None and not args.stdin:
        import os

        candidate = os.path.join(args.path, ".secretpeekignore")
        if os.path.isfile(candidate):
            allowlist_path = candidate
    if allowlist_path is not None:
        try:
            allowlist = Allowlist.from_file(allowlist_path)
        except AllowlistError as exc:
            return _fail(str(exc))

    config = ScanConfig(
        root=args.path,
        exclude=tuple(args.exclude),
        include_ext=tuple(
            ext if ext.startswith(".") else "." + ext for ext in args.ext
        ),
        max_size=args.max_size,
        respect_gitignore=not args.no_ignore,
        allowlist=allowlist,
        disabled_rules=frozenset(args.allow),
        min_severity=args.min_severity,
    )

    try:
        if args.stdin:
            text = sys.stdin.read()
            result = scan_stream(text, config)
        elif args.staged:
            result = scan_files(staged_files(args.path), args.path, config)
        else:
            import os

            if not os.path.isdir(args.path):
                return _fail(f"not a directory: {args.path}")
            result = scan_path(args.path, config)
    except RuntimeError as exc:
        return _fail(str(exc))

    report = _render(result, args)
    if args.output:
        try:
            write_atomic(args.output, report)
        except OSError as exc:
            return _fail(f"cannot write {args.output}: {exc}")
    else:
        sys.stdout.write(report)

    return EXIT_FINDINGS if result.findings else EXIT_CLEAN


if __name__ == "__main__":
    raise SystemExit(main())
