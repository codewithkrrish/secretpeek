"""CLI: exit codes, output formats, flags, error handling."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path

import pytest

from secretpeek.cli import main
from tests.conftest import copy_fixture, write_file, write_leaky


def test_clean_dir_exits_zero(tmp_path: Path, capsys) -> None:
    copy_fixture(tmp_path, "clean.py")
    assert main([str(tmp_path)]) == 0
    assert "Clean" in capsys.readouterr().out


def test_leaky_dir_exits_one(tmp_path: Path, capsys) -> None:
    write_leaky(tmp_path, "leaky.py")
    assert main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "AKIAIOSFODNN7EXAMPLE" not in out  # the full secret never appears
    assert "AKIA…LE" in out  # only the redacted preview does
    assert "aws-access-key" in out
    assert "github-token" in out


def test_missing_directory_exits_two(capsys) -> None:
    assert main(["/does/not/exist"]) == 2
    assert "not a directory" in capsys.readouterr().err


def test_json_output_parses(tmp_path: Path) -> None:
    write_leaky(tmp_path, "leaky.py")
    copy_fixture(tmp_path, "clean.py")
    import sys
    from io import StringIO

    old = sys.stdout
    sys.stdout = StringIO()
    try:
        code = main([str(tmp_path), "--json"])
    finally:
        out = sys.stdout.getvalue()
        sys.stdout = old
    assert code == 1
    payload = json.loads(out)
    assert payload["tool"] == "secretpeek"
    assert payload["summary"]["total"] >= 10
    assert payload["files_scanned"] == 2
    assert all("preview" in f for f in payload["findings"])


def test_sarif_output_is_valid_shape(tmp_path: Path, capsys) -> None:
    write_leaky(tmp_path, "leaky.py")
    assert main([str(tmp_path), "--sarif"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "2.1.0"
    run = payload["runs"][0]
    assert run["tool"]["driver"]["name"] == "secretpeek"
    assert len(run["results"]) >= 10
    first = run["results"][0]
    assert first["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def test_json_and_sarif_conflict(capsys) -> None:
    assert main([".", "--json", "--sarif"]) == 2
    assert "can't be used together" in capsys.readouterr().err


def test_unknown_rule_exits_two(capsys) -> None:
    assert main([".", "--allow", "not-a-rule"]) == 2
    assert "unknown rule" in capsys.readouterr().err


def test_allow_flag_suppresses_only_that_rule(tmp_path: Path) -> None:
    write_file(tmp_path / "one.py", 'k = "AKIAIOSFODNN7EXAMPLE"')
    assert main([str(tmp_path), "--allow", "aws-access-key"]) == 0
    # Allowing a different rule changes nothing.
    assert main([str(tmp_path), "--allow", "jwt"]) == 1


def test_output_file_is_written_atomically(tmp_path: Path) -> None:
    write_leaky(tmp_path, "leaky.py")
    report = tmp_path / "report.txt"
    assert main([str(tmp_path), "--output", str(report)]) == 1
    assert report.exists()
    assert "aws-access-key" in report.read_text()
    assert not list(tmp_path.glob(".secretpeek-*.tmp"))


def test_quiet_mode_prints_only_summary(tmp_path: Path, capsys) -> None:
    write_leaky(tmp_path, "leaky.py")
    assert main([str(tmp_path), "--quiet"]) == 1
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    assert "secret(s)" in out


def test_stdin_mode() -> None:
    import sys

    old = sys.stdin
    sys.stdin = io.StringIO('key = "AKIAIOSFODNN7EXAMPLE"\n')
    try:
        assert main(["--stdin"]) == 1
    finally:
        sys.stdin = old


def test_list_rules(capsys) -> None:
    assert main(["--list-rules"]) == 0
    out = capsys.readouterr().out
    assert "aws-access-key" in out
    assert "high-entropy-string" in out


def test_staged_needs_a_git_repo(tmp_path: Path, capsys) -> None:
    assert main([str(tmp_path), "--staged"]) == 2
    assert "not a git repository" in capsys.readouterr().err


@pytest.mark.skipif(
    subprocess.run(["which", "git"], capture_output=True).returncode != 0,
    reason="git not installed",
)
def test_staged_scans_only_staged_files(tmp_path: Path) -> None:
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.email", "t@t.t"], cwd=tmp_path, check=True)
    subprocess.run(["git", "config", "user.name", "t"], cwd=tmp_path, check=True)
    write_file(tmp_path / "committed.py", 'k = "AKIAIOSFODNN7EXAMPLE"')
    subprocess.run(["git", "add", "committed.py"], cwd=tmp_path, check=True)
    subprocess.run(["git", "commit", "-qm", "init"], cwd=tmp_path, check=True)
    # Unstaged leak must NOT be found by --staged.
    write_file(tmp_path / "unstaged.py", 'k = "AKIAIOSFODNN7EXAMPLE"')
    # Staged leak must be found.
    write_file(tmp_path / "staged.py",
               'k = "ghp_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"')
    subprocess.run(["git", "add", "staged.py"], cwd=tmp_path, check=True)
    assert main([str(tmp_path), "--staged"]) == 1
