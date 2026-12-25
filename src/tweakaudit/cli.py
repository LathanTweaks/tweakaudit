"""Command line interface: ``tweakaudit scan`` and ``tweakaudit undo``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__, regfile
from .output import protect_inputs
from .regfile import RegFileError
from .report import highest, json_report, sarif_report, text_report
from .rules import RISK_ORDER, RISKS
from .scan import discover, read_text, scan_file
from .undo import UndoError, WindowsRegistry, build_undo, undo_comments

EXIT_OK = 0
EXIT_RISK = 1
EXIT_ERROR = 2


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tweakaudit",
        description="See what a Windows tweak script changes before you run it.",
    )
    parser.add_argument("--version", action="version", version=f"tweakaudit {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)

    scan = commands.add_parser(
        "scan",
        help="explain what .reg, .ps1, .psm1, .bat and .cmd files change",
        description=(
            "Explain what .reg, .ps1, .psm1, .bat and .cmd files change and how risky it is. "
            "Files are read as text and never run."
        ),
    )
    scan.add_argument("paths", nargs="+", type=Path, help="files or folders to scan")
    scan.add_argument("--all", action="store_true", help="also show info-level changes")
    scan.add_argument("--json", action="store_true", help="print JSON instead of text")
    scan.add_argument("--sarif", type=Path, metavar="FILE", help="also write a SARIF file for code scanning")
    scan.add_argument(
        "--fail-on",
        choices=RISKS,
        metavar="RISK",
        help=f"exit with code 1 if anything is this risky or worse ({', '.join(RISKS)})",
    )

    undo = commands.add_parser(
        "undo",
        help="make a .reg file that reverses a .reg tweak (Windows only)",
        description="Read the current registry (without changing it) and write a .reg file that puts "
        "back everything the given .reg file would change. Run this before applying the tweak.",
    )
    undo.add_argument("file", type=Path, help="the .reg tweak you are about to apply")
    undo.add_argument("-o", "--output", type=Path, help="where to write the undo file")
    undo.add_argument("--force", action="store_true", help="overwrite the output file if it exists")
    return parser


def _scan(args: argparse.Namespace) -> int:
    missing = [path for path in args.paths if not path.exists()]
    if missing:
        print(f"tweakaudit: no such file or folder: {missing[0]}", file=sys.stderr)
        return EXIT_ERROR
    files = discover(args.paths)
    if not files:
        print("tweakaudit: no .reg, .ps1, .psm1, .bat or .cmd files found", file=sys.stderr)
        return EXIT_ERROR
    reports = [scan_file(path) for path in files]
    if args.json:
        sys.stdout.write(json_report(reports))
    else:
        sys.stdout.write(text_report(reports, "info" if args.all else "low"))
    if args.sarif:
        try:
            protect_inputs(args.sarif, files)
            args.sarif.write_text(sarif_report(reports), encoding="utf-8")
        except (OSError, ValueError) as exc:
            print(f"tweakaudit: {exc}", file=sys.stderr)
            return EXIT_ERROR
    if any(report.error is not None for report in reports):
        return EXIT_ERROR
    top = highest(reports)
    if args.fail_on and top and RISK_ORDER[top] >= RISK_ORDER[args.fail_on]:
        return EXIT_RISK
    return EXIT_OK


def _undo(args: argparse.Namespace) -> int:
    source: Path = args.file
    output: Path = args.output or source.with_name(f"{source.stem}.undo.reg")
    if output.exists() and not args.force:
        print(f"tweakaudit: {output} already exists (use --force to replace it)", file=sys.stderr)
        return EXIT_ERROR
    try:
        protect_inputs(output, [source])
        parsed = regfile.parse(read_text(source))
        reader = WindowsRegistry()
        ops = build_undo(parsed.ops, reader)
        output.write_bytes(regfile.dump_bytes(ops, undo_comments(source.name)))
    except (OSError, ValueError, RegFileError, UndoError) as exc:
        print(f"tweakaudit: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"Wrote {output} ({len(ops)} entries). Keep it until you are happy with the tweak.")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "scan":
        return _scan(args)
    return _undo(args)


if __name__ == "__main__":
    raise SystemExit(main())
