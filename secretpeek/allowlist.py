"""Allowlist handling — the file that keeps false positives quiet.

``.secretpeekignore`` lives in the scanned root (or wherever
``--allowlist`` points). Three kinds of line:

- ``path/to/file.py:123`` — ignore the finding at that file and line.
- ``path/to/file.py`` — skip that file entirely (handy for test
  fixtures full of deliberately planted fake secrets).
- ``rule-id`` — turn that rule off for this scan (same as ``--allow``).

Blank lines and ``#`` comments are ignored. Paths are matched as a
suffix or a glob, so ``tests/fixtures/leaky.py`` also matches
``./tests/fixtures/leaky.py``.
"""

from __future__ import annotations

import fnmatch
import os


class Allowlist:
    """Parsed allowlist entries."""

    def __init__(self) -> None:
        self.file_lines: set[tuple[str, int]] = set()
        self.file_paths: set[str] = set()
        self.disabled_rules: set[str] = set()

    @classmethod
    def from_file(cls, path: str) -> "Allowlist":
        allow = cls()
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                lines = handle.read().splitlines()
        except OSError as exc:
            raise AllowlistError(f"cannot read allowlist {path}: {exc}") from exc
        allow.add_lines(lines)
        return allow

    def add_lines(self, lines: list[str]) -> None:
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            # "path:line" — but Windows-style "C:\..." paths never show
            # up here; a colon followed by digits is a line number.
            if ":" in line:
                path_part, _, line_part = line.rpartition(":")
                if line_part.isdigit() and path_part:
                    self.file_lines.add((path_part, int(line_part)))
                    continue
            if "/" in line or line.endswith((".py", ".js", ".ts", ".env", ".txt",
                                             ".json", ".yaml", ".yml", ".toml",
                                             ".cfg", ".ini", ".sh")):
                self.file_paths.add(line)
            else:
                # No slash, no file extension: treat it as a rule id.
                self.disabled_rules.add(line)

    def _path_matches(self, pattern: str, path: str) -> bool:
        if fnmatch.fnmatch(path, pattern) or fnmatch.fnmatch(
            os.path.basename(path), pattern
        ):
            return True
        # Suffix match so "tests/x.py" matches "./tests/x.py".
        return path.endswith(pattern) or path.endswith("/" + pattern)

    def is_file_skipped(self, path: str) -> bool:
        return any(self._path_matches(p, path) for p in self.file_paths)

    def is_finding_allowed(self, path: str, line: int, rule_id: str) -> bool:
        if rule_id in self.disabled_rules:
            return True
        return any(
            ln == line and self._path_matches(p, path)
            for p, ln in self.file_lines
        )

    def is_rule_disabled(self, rule_id: str) -> bool:
        return rule_id in self.disabled_rules


class AllowlistError(Exception):
    """Raised when the allowlist file can't be read or parsed."""
