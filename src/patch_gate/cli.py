"""Command-line interface for patch-gate."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .formatters import format_result
from .models import AuditConfig, Severity
from .parser import PatchLimitError
from .rules import RULE_CATALOG, audit_patch_file, audit_patch_text


def _positive_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Expected integer, got '{value}'") from exc
    if parsed < 1:
        raise argparse.ArgumentTypeError("Value must be >= 1")
    return parsed


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="patch-gate",
        description=(
            "Pre-apply security & integrity auditor for unified .patch and .diff files."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command")

    audit_p = subparsers.add_parser(
        "audit",
        help="Audit a .patch/.diff file (or '-' for stdin) before applying.",
    )
    audit_p.add_argument(
        "target",
        help="Path to unified/Git patch file, or '-' to read from stdin.",
    )
    audit_p.add_argument(
        "--format",
        choices=("text", "json", "md", "sarif", "github"),
        default="text",
        help="Output report format (default: text).",
    )
    audit_p.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical"),
        default="high",
        help="Minimum severity that causes exit code 1 (default: high).",
    )
    audit_p.add_argument(
        "--ignore-rule",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Rule ID(s) to ignore (repeatable or comma-separated, e.g. PG009).",
    )
    audit_p.add_argument(
        "--allow-path",
        action="append",
        default=[],
        metavar="GLOB",
        help="Allowed POSIX path glob(s); files outside emit PG012 (repeatable).",
    )
    audit_p.add_argument(
        "--max-files",
        type=_positive_int,
        default=200,
        help="Blast-radius limit for files touched (default: 200).",
    )
    audit_p.add_argument(
        "--max-added-lines",
        type=_positive_int,
        default=5000,
        help="Blast-radius limit for total added lines (default: 5000).",
    )
    audit_p.add_argument(
        "--max-deleted-files",
        type=_positive_int,
        default=50,
        help="Blast-radius limit for deleted files (default: 50).",
    )
    audit_p.add_argument(
        "--max-bytes",
        type=_positive_int,
        default=10 * 1024 * 1024,
        help="Hard DoS byte limit for input patch (default: 10485760).",
    )
    audit_p.add_argument(
        "--max-lines",
        type=_positive_int,
        default=200_000,
        help="Hard DoS line limit for input patch (default: 200000).",
    )
    audit_p.add_argument(
        "--output",
        metavar="FILE",
        help="Write formatted report to FILE instead of stdout.",
    )
    audit_p.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress stdout report when audit passes.",
    )

    subparsers.add_parser(
        "rules",
        help="List all built-in security & integrity rules (PG001-PG012).",
    )

    return parser


def _parse_ignore_rules(raw_items: list[str]) -> frozenset[str]:
    result: set[str] = set()
    for item in raw_items:
        for part in item.split(","):
            code = part.strip().upper()
            if not code:
                continue
            if code not in RULE_CATALOG:
                raise ValueError(
                    f"Unknown rule ID '{code}'. Run 'patch-gate rules' to list valid IDs."
                )
            result.add(code)
    return frozenset(result)


def _read_stdin_bounded(max_bytes: int) -> str:
    """Read stdin safely without buffering unbounded bytes in memory."""
    raw = sys.stdin.buffer.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise PatchLimitError(
            f"Patch from stdin exceeds safety limit ({max_bytes} bytes)."
        )
    return raw.decode("utf-8", errors="replace")


def _cmd_rules() -> int:
    for rule_id, meta in sorted(RULE_CATALOG.items()):
        sev = meta["default_severity"].upper()
        sys.stdout.write(f"{rule_id} [{sev}] {meta['title']}\n  {meta['help']}\n")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning exit code 0 (pass), 1 (findings), or 2 (error)."""
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command is None:
        parser.print_help(sys.stderr)
        return 2

    if args.command == "rules":
        return _cmd_rules()

    try:
        ignored = _parse_ignore_rules(args.ignore_rule)
    except ValueError as exc:
        sys.stderr.write(f"patch-gate error: {exc}\n")
        return 2

    config = AuditConfig(
        fail_on=Severity(args.fail_on),
        ignore_rules=ignored,
        allow_paths=tuple(args.allow_path),
        max_bytes=args.max_bytes,
        max_lines=args.max_lines,
        max_files=args.max_files,
        max_added_lines=args.max_added_lines,
        max_deleted_files=args.max_deleted_files,
    )

    try:
        if args.target == "-":
            text = _read_stdin_bounded(config.max_bytes)
            result = audit_patch_text(text, source="<stdin>", config=config)
        else:
            result = audit_patch_file(args.target, config=config)
    except (FileNotFoundError, IsADirectoryError, PermissionError, OSError, PatchLimitError) as exc:
        sys.stderr.write(f"patch-gate error: {exc}\n")
        return 2

    rendered = format_result(result, args.format, version=__version__)

    if args.output:
        try:
            Path(args.output).write_text(rendered, encoding="utf-8")
        except OSError as exc:
            sys.stderr.write(f"patch-gate error: failed to write output file: {exc}\n")
            return 2
    elif not (args.quiet and result.passed):
        sys.stdout.write(rendered)

    return 0 if result.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
