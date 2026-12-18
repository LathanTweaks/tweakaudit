"""Text, JSON and SARIF output."""

from __future__ import annotations

import json
import textwrap
from collections import Counter
from typing import Any

from . import __version__
from .rules import RISK_ORDER, RISKS, UNDO_FILE, Finding, worst
from .scan import FileReport

HOMEPAGE = "https://github.com/LathanTweaks/tweakaudit"

LIMITS = (
    "TweakAudit reads files as text and never runs them. It only lists commands it recognizes, "
    "so a short report does not prove a script is safe."
)


def counts(reports: list[FileReport]) -> Counter[str]:
    return Counter(finding.risk for report in reports for finding in report.findings)


def highest(reports: list[FileReport]) -> str | None:
    return worst([finding for report in reports for finding in report.findings])


def text_report(reports: list[FileReport], minimum: str = "low", width: int = 100) -> str:
    out: list[str] = []
    floor = RISK_ORDER[minimum]
    indent = " " * 23
    for report in reports:
        if report.error is not None:
            out.append(f"{report.path}: could not read it: {report.error}")
            out.append("")
            continue
        shown = [finding for finding in report.findings if RISK_ORDER[finding.risk] >= floor]
        noun = "change" if len(report.findings) == 1 else "changes"
        out.append(f"{report.path}  ({len(report.findings)} {noun} found in {report.lines} lines)")
        if not report.findings:
            out.append("  No changes that TweakAudit recognizes.")
        for finding in sorted(shown, key=lambda f: (-RISK_ORDER[f.risk], f.line)):
            out.append(f"  {finding.risk.upper():<9} line {finding.line:<6}{finding.title}")
            for part in (finding.target, finding.why):
                if part:
                    out.extend(textwrap.wrap(part, width, initial_indent=indent, subsequent_indent=indent))
            if finding.undo and finding.undo != UNDO_FILE:
                out.extend(
                    textwrap.wrap(finding.undo, width, initial_indent=indent, subsequent_indent=indent)
                )
        hidden = len(report.findings) - len(shown)
        if hidden:
            out.append(f"  ({hidden} lower-risk {'change' if hidden == 1 else 'changes'} hidden; use --all)")
        if report.kind == "reg" and report.findings:
            out.append(f"  To be able to undo this file, first run: tweakaudit undo {report.path}")
        out.append("")

    total = counts(reports)
    parts = [f"{total[risk]} {risk}" for risk in reversed(RISKS) if total[risk]]
    scanned = sum(report.error is None for report in reports)
    failed = len(reports) - scanned
    files = "file" if scanned == 1 else "files"
    if failed:
        out.append(f"Scan incomplete: {failed} of {len(reports)} files could not be checked.")
    if scanned:
        out.append(f"Checked {scanned} {files}: " + (", ".join(parts) if parts else "nothing found") + ".")
    top = highest(reports)
    if top:
        out.append(f"Highest risk: {top.upper()}")
    out.extend(textwrap.wrap(LIMITS, width))
    return "\n".join(out) + "\n"


def _finding_dict(finding: Finding) -> dict[str, Any]:
    return {
        "rule": finding.rule,
        "risk": finding.risk,
        "title": finding.title,
        "why": finding.why,
        "target": finding.target,
        "line": finding.line,
        "undo": finding.undo,
    }


def json_report(reports: list[FileReport]) -> str:
    total = counts(reports)
    failed = sum(report.error is not None for report in reports)
    data = {
        "tool": "tweakaudit",
        "version": __version__,
        "files": [
            {
                "path": report.path,
                "kind": report.kind,
                "lines": report.lines,
                "error": report.error,
                "findings": [_finding_dict(finding) for finding in report.findings],
            }
            for report in reports
        ],
        "summary": {
            "counts": {risk: total[risk] for risk in RISKS},
            "highest": highest(reports),
            "files_checked": len(reports) - failed,
            "files_failed": failed,
            "scan_complete": failed == 0,
        },
        "limits": LIMITS,
    }
    return json.dumps(data, indent=2) + "\n"


SARIF_LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
SECURITY_SEVERITY = {"critical": "9.0", "high": "7.0", "medium": "5.0", "low": "2.0", "info": "0.0"}


def sarif_report(reports: list[FileReport]) -> str:
    """SARIF 2.1.0, the format GitHub code scanning reads."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []
    for report in reports:
        uri = report.path.replace("\\", "/")
        if report.error is not None:
            failures.append(
                {
                    "level": "error",
                    "message": {"text": report.error},
                    "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
                }
            )
            continue
        for finding in report.findings:
            if finding.rule not in rules:
                rules[finding.rule] = {
                    "id": finding.rule,
                    "shortDescription": {"text": finding.title},
                    "helpUri": f"{HOMEPAGE}/blob/main/docs/rules.md",
                    "properties": {"security-severity": SECURITY_SEVERITY[finding.risk]},
                }
            results.append(
                {
                    "ruleId": finding.rule,
                    "level": SARIF_LEVELS[finding.risk],
                    "message": {"text": f"{finding.title}. {finding.why}".strip()},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": max(finding.line, 1)},
                            }
                        }
                    ],
                    "properties": {"risk": finding.risk, "target": finding.target},
                }
            )
    data = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "TweakAudit",
                        "version": __version__,
                        "informationUri": HOMEPAGE,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "invocations": [
                    {"executionSuccessful": not failures, "toolExecutionNotifications": failures}
                ],
            }
        ],
    }
    return json.dumps(data, indent=2) + "\n"
