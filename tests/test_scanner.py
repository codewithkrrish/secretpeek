"""Scanner: findings, dedupe, allowlist, gitignore, skips, severity."""

from __future__ import annotations

from pathlib import Path

from secretpeek.allowlist import Allowlist
from secretpeek.scanner import ScanConfig, scan_path, scan_text
from tests.conftest import (
    FIXTURES,
    LEAKY_ENV,
    LEAKY_PY,
    copy_fixture,
    write_file,
    write_leaky,
)


def rule_ids(text: str, **kwargs) -> list[str]:
    return [f.rule_id for f in scan_text(text, "test.py", ScanConfig(**kwargs))]


def test_leaky_fixture_finds_every_planted_secret() -> None:
    found = set(rule_ids(LEAKY_PY))
    expected = {
        "aws-access-key",
        "github-token",
        "slack-token",
        "stripe-test-key",
        "openai-key",
        "discord-token",
        "telegram-token",
        "jwt",
        "private-key",
        "password-assign",
        "high-entropy-string",
    }
    assert expected <= found, f"missing: {expected - found}"


def test_leaky_env_fixture() -> None:
    found = set(rule_ids(LEAKY_ENV))
    assert {"aws-access-key", "aws-secret-key", "db-connection-string",
            "sendgrid-key"} <= found


def test_clean_fixture_is_clean() -> None:
    text = (FIXTURES / "clean.py").read_text()
    assert scan_text(text, "clean.py", ScanConfig()) == []


def test_empty_input_is_clean() -> None:
    assert scan_text("", "empty.py", ScanConfig()) == []


def test_overlapping_rules_report_once() -> None:
    # A Stripe test key is also a long random string; it must be one
    # finding (stripe-test-key), not two.
    findings = scan_text('key = "sk_test_' + '4eC39HqLyjWDarjtT1zdp7dc"',
                         "t.py", ScanConfig())
    assert [f.rule_id for f in findings] == ["stripe-test-key"]


def test_findings_carry_location_and_redacted_preview() -> None:
    findings = scan_text('token = "ghp_' + 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"',
                         "t.py", ScanConfig())
    assert len(findings) == 1
    finding = findings[0]
    assert finding.line == 1
    assert finding.column == 10
    assert finding.rule_id == "github-token"
    assert finding.severity == "high"
    # Preview shows the edges only — the full token never appears.
    assert "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789" not in finding.preview
    assert finding.preview.startswith("ghp_")


def test_inline_suppression_marker() -> None:
    line = 'key = "AKIAIOSFODNN7EXAMPLE"  # secretpeek: ignore'
    assert scan_text(line, "t.py", ScanConfig()) == []
    two_lines = "# secretpeek: ignore\nkey = \"AKIAIOSFODNN7EXAMPLE\"\n"
    assert scan_text(two_lines, "t.py", ScanConfig()) == []


def test_allowlist_disables_rule() -> None:
    allow = Allowlist()
    allow.add_lines(["aws-access-key"])
    findings = scan_text('k = "AKIAIOSFODNN7EXAMPLE"', "t.py",
                         ScanConfig(allowlist=allow))
    assert findings == []


def test_allowlist_file_and_line() -> None:
    allow = Allowlist()
    allow.add_lines(["t.py:1"])
    findings = scan_text('k = "AKIAIOSFODNN7EXAMPLE"', "t.py",
                         ScanConfig(allowlist=allow))
    assert findings == []
    # Same secret on another line still fires.
    findings = scan_text('k = "x"\nk = "AKIAIOSFODNN7EXAMPLE"', "t.py",
                         ScanConfig(allowlist=allow))
    assert len(findings) == 1


def test_cli_flag_disables_rule() -> None:
    findings = scan_text('k = "AKIAIOSFODNN7EXAMPLE"', "t.py",
                         ScanConfig(disabled_rules=frozenset({"aws-access-key"})))
    assert findings == []


def test_min_severity_filters_medium() -> None:
    # A JWT is medium; with --min-severity high it must not appear.
    text = ("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0"
            ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
    assert rule_ids(text, min_severity="high") == []
    assert rule_ids(text, min_severity="medium") == ["jwt"]


def test_gitignore_is_respected(tmp_path: Path) -> None:
    write_file(tmp_path / ".gitignore", "ignored/\n*.log\n")
    write_file(tmp_path / "ignored" / "leak.py", 'k = "AKIAIOSFODNN7EXAMPLE"')
    write_file(tmp_path / "debug.log", 'k = "AKIAIOSFODNN7EXAMPLE"')
    write_file(tmp_path / "ok.py", 'k = "AKIAIOSFODNN7EXAMPLE"')
    result = scan_path(str(tmp_path), ScanConfig(root=str(tmp_path)))
    # .gitignore itself is scanned too (it holds no secrets); only ok.py
    # should produce findings.
    assert result.files_scanned == 2
    assert [f.path for f in result.findings] == ["ok.py"]


def test_no_ignore_flag_scans_gitignored_files(tmp_path: Path) -> None:
    write_file(tmp_path / ".gitignore", "ignored/\n")
    write_file(tmp_path / "ignored" / "leak.py", 'k = "AKIAIOSFODNN7EXAMPLE"')
    result = scan_path(
        str(tmp_path),
        ScanConfig(root=str(tmp_path), respect_gitignore=False),
    )
    # .gitignore itself is scanned too.
    assert result.files_scanned == 2


def test_binary_and_oversized_files_are_skipped(tmp_path: Path) -> None:
    binary = tmp_path / "blob.bin"
    binary.write_bytes(b"\x00\x01\x02AKIAIOSFODNN7EXAMPLE")
    big = tmp_path / "big.txt"
    big.write_text("x" * 100 + "\n")
    result = scan_path(
        str(tmp_path), ScanConfig(root=str(tmp_path), max_size=50)
    )
    assert result.files_scanned == 0
    assert result.files_skipped == 2
    assert result.findings == []


def test_git_dir_is_never_scanned(tmp_path: Path) -> None:
    write_file(tmp_path / ".git" / "config", 'k = "AKIAIOSFODNN7EXAMPLE"')
    result = scan_path(str(tmp_path), ScanConfig(root=str(tmp_path)))
    assert result.files_scanned == 0
    assert result.findings == []


def test_exclude_glob(tmp_path: Path) -> None:
    write_file(tmp_path / "vendor" / "leak.py", 'k = "AKIAIOSFODNN7EXAMPLE"')
    write_file(tmp_path / "main.py", 'k = "AKIAIOSFODNN7EXAMPLE"')
    result = scan_path(
        str(tmp_path),
        ScanConfig(root=str(tmp_path), exclude=("vendor/**",)),
    )
    assert result.files_scanned == 1


def test_scan_path_on_own_fixtures(tmp_path: Path) -> None:
    write_leaky(tmp_path, "leaky.py")
    copy_fixture(tmp_path, "clean.py")
    result = scan_path(str(tmp_path), ScanConfig(root=str(tmp_path)))
    assert result.files_scanned == 2
    assert len(result.findings) >= 10
    assert {f.path for f in result.findings} == {"leaky.py"}
