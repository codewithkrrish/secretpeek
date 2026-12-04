"""Report writers: human text, JSON, and SARIF.

Text goes to stdout by default. ``--output`` writes to a file instead,
atomically (temp file + rename) so a crash mid-write can't leave a
half-written report behind.
"""

from __future__ import annotations

import json
import os
import tempfile

from .rules import get_rule
from .scanner import ScanResult

VERSION = "0.1.0"


def format_text(result: ScanResult) -> str:
    """Plain-English report, grouped by file."""
    lines: list[str] = []
    if not result.findings:
        lines.append("Clean — no secrets found.")
    else:
        high = sum(1 for f in result.findings if f.severity == "high")
        medium = len(result.findings) - high
        lines.append(
            f"Found {len(result.findings)} secret(s) "
            f"({high} high, {medium} medium) in "
            f"{len({f.path for f in result.findings})} file(s):"
        )
        current_file = None
        for finding in result.findings:
            if finding.path != current_file:
                current_file = finding.path
                lines.append("")
                lines.append(finding.path)
            lines.append(
                f"  {finding.line}:{finding.column} "
                f"[{finding.rule_id}] {finding.severity} — {finding.preview}"
            )
            lines.append(f"    {finding.message}")
    lines.append("")
    lines.append(
        f"Scanned {result.files_scanned} file(s), "
        f"skipped {result.files_skipped}."
    )
    return "\n".join(lines) + "\n"


def format_json(result: ScanResult) -> str:
    """Machine-readable report for CI scripts."""
    high = sum(1 for f in result.findings if f.severity == "high")
    payload = {
        "tool": "secretpeek",
        "version": VERSION,
        "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped,
        "findings": [f.to_dict() for f in result.findings],
        "summary": {
            "total": len(result.findings),
            "high": high,
            "medium": len(result.findings) - high,
        },
    }
    return json.dumps(payload, indent=2) + "\n"


def format_sarif(result: ScanResult) -> str:
    """Minimal SARIF 2.1.0, for GitHub code scanning and other CI tools."""
    rules = []
    seen: set[str] = set()
    for finding in result.findings:
        if finding.rule_id in seen:
            continue
        seen.add(finding.rule_id)
        rule = get_rule(finding.rule_id)
        rules.append(
            {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {
                    "text": rule.name if rule else finding.rule_id
                },
                "fullDescription": {"text": finding.message},
                "defaultConfiguration": {
                    "level": "error" if finding.severity == "high" else "warning"
                },
            }
        )
    # The entropy rule isn't in RULES, so give it a SARIF entry too.
    if "high-entropy-string" in seen and not any(
        r["id"] == "high-entropy-string" for r in rules
    ):
        rules.append(
            {
                "id": "high-entropy-string",
                "name": "high-entropy-string",
                "shortDescription": {"text": "High-entropy string"},
                "fullDescription": {
                    "text": "A long, high-entropy string that may be a secret."
                },
                "defaultConfiguration": {"level": "warning"},
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "secretpeek",
                        "version": VERSION,
                        "informationUri": "https://github.com/codewithkrrish/secretpeek",
                        "rules": rules,
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": "error" if f.severity == "high" else "warning",
                        "message": {"text": f"{f.message} ({f.preview})"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.path},
                                    "region": {
                                        "startLine": f.line,
                                        "startColumn": f.column,
                                    },
                                }
                            }
                        ],
                    }
                    for f in result.findings
                ],
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def write_atomic(path: str, content: str) -> None:
    """Write content to path via a temp file + rename (no torn writes)."""
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp_path = tempfile.mkstemp(dir=directory, prefix=".secretpeek-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
