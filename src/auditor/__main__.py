"""Command-line entry point for Auditor."""

from __future__ import annotations

import argparse
import json
import textwrap
from dataclasses import asdict
from typing import List, Sequence

from . import __version__
from .checks.ssh import DEFAULT_CONFIG_PATH, check_ssh
from .models import Finding

_TABLE_LIMITS = (30, 8, 10, 30, 32, 60)


def _format_table(findings: Sequence[Finding]) -> str:
    headers = ("CHECK", "STATUS", "SEVERITY", "EXPECTED", "ACTUAL", "EVIDENCE")
    rows = [
        (
            finding.check_id,
            finding.status.upper(),
            finding.severity,
            finding.expected,
            finding.actual,
            finding.evidence,
        )
        for finding in findings
    ]

    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = min(
                max(widths[index], len(str(cell))),
                _TABLE_LIMITS[index],
            )

    lines: List[str] = []
    for row in rows:
        wrapped = [
            textwrap.wrap(str(cell), width=width) or [""]
            for cell, width in zip(row, widths)
        ]
        height = max(len(cell_lines) for cell_lines in wrapped)
        for line_number in range(height):
            parts = []
            for cell_lines, width in zip(wrapped, widths):
                text = (
                    cell_lines[line_number]
                    if line_number < len(cell_lines)
                    else ""
                )
                parts.append(text.ljust(width))
            lines.append("  ".join(parts).rstrip())

    header = "  ".join(
        label.ljust(width) for label, width in zip(headers, widths)
    ).rstrip()
    separator = "  ".join("-" * width for width in widths)
    return "\n".join([header, separator, *lines])


def _summary(findings: Sequence[Finding]) -> str:
    passed = sum(finding.status == "pass" for finding in findings)
    failed = sum(finding.status == "fail" for finding in findings)
    errors = sum(finding.status == "error" for finding in findings)
    return f"{passed} passed, {failed} failed, {errors} error(s)"


def _run_ssh(args: argparse.Namespace) -> None:
    findings = check_ssh(args.config)

    if args.json:
        print(json.dumps([asdict(finding) for finding in findings], indent=2))
        return

    print(_format_table(findings))
    print()
    print(_summary(findings))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="auditor")
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    ssh_parser = subparsers.add_parser(
        "ssh",
        help="Audit an OpenSSH server configuration",
    )
    ssh_parser.add_argument(
        "--config",
        default=DEFAULT_CONFIG_PATH,
        metavar="PATH",
        help=f"path to sshd_config (default: {DEFAULT_CONFIG_PATH})",
    )
    ssh_parser.add_argument(
        "--json",
        action="store_true",
        help="print findings as JSON",
    )

    return parser


def main() -> None:
    parser = _build_parser()
    args = parser.parse_args()

    if args.command == "ssh":
        _run_ssh(args)
        return

    parser.print_help()


if __name__ == "__main__":
    main()
