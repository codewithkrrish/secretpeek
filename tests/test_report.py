"""Report writers: text, JSON, SARIF, atomic file writes."""

from __future__ import annotations

import json
from pathlib import Path

from secretpeek.report import (
    format_json,
    format_sarif,
    format_text,
    write_atomic,
)
from secretpeek.scanner import Finding, ScanResult


def _result() -> ScanResult:
    return ScanResult(
        findings=[
            Finding("a.py", 3, 8, "aws-access-key", "high", "AKIA…LE",
                    "AWS access key ID."),
            Finding("a.py", 9, 1, "jwt", "medium", "eyJh…5c", "A JWT."),
            Finding("b.py", 1, 1, "github-token", "high", "ghp_…89",
                    "GitHub token."),
        ],
        files_scanned=5,
        files_skipped=1,
    )


def test_text_report_groups_by_file() -> None:
    out = format_text(_result())
    assert "3 secret(s) (2 high, 1 medium)" in out
    assert "a.py\n  3:8 [aws-access-key] high — AKIA…LE" in out
    assert "Scanned 5 file(s), skipped 1." in out


def test_text_report_clean() -> None:
    out = format_text(ScanResult(files_scanned=4, files_skipped=0))
    assert out.startswith("Clean")


def test_json_report_counts() -> None:
    payload = json.loads(format_json(_result()))
    assert payload["summary"] == {"total": 3, "high": 2, "medium": 1}
    assert payload["files_scanned"] == 5
    assert payload["findings"][0]["file"] == "a.py"


def test_sarif_report_structure() -> None:
    payload = json.loads(format_sarif(_result()))
    assert payload["version"] == "2.1.0"
    run = payload["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert rule_ids == {"aws-access-key", "jwt", "github-token"}
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels == {
        "aws-access-key": "error",
        "jwt": "warning",
        "github-token": "error",
    }


def test_write_atomic_replaces_and_leaves_no_temp(tmp_path: Path) -> None:
    target = tmp_path / "out.txt"
    target.write_text("old content")
    write_atomic(str(target), "new content")
    assert target.read_text() == "new content"
    assert list(tmp_path.glob("*.tmp")) == []
