"""A small, honest subset of .gitignore matching.

Full gitignore has more corners than a scanner needs (character
classes, ``**`` in the middle, per-directory files). This covers the
patterns people actually write: ``*.log``, ``build/``, ``/dist``,
``docs/*.tmp``, and ``!`` negations where the last matching pattern
wins. Anything fancier falls back to fnmatch and usually still works.
"""

from __future__ import annotations

import fnmatch
import os


class Gitignore:
    """Parsed .gitignore rules for one directory tree."""

    def __init__(self, patterns: list[tuple[str, bool, bool]]) -> None:
        # (pattern, negated, dir_only)
        self.patterns = patterns

    @classmethod
    def from_file(cls, path: str) -> "Gitignore":
        """Parse a .gitignore file. A missing file means no rules."""
        try:
            with open(path, encoding="utf-8", errors="replace") as handle:
                lines = handle.read().splitlines()
        except OSError:
            return cls([])
        return cls.from_lines(lines)

    @classmethod
    def from_lines(cls, lines: list[str]) -> "Gitignore":
        patterns: list[tuple[str, bool, bool]] = []
        for raw in lines:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            negated = line.startswith("!")
            if negated:
                line = line[1:]
            dir_only = line.endswith("/")
            if dir_only:
                line = line.rstrip("/")
            if line.startswith("/"):
                line = line[1:]
            if line:
                patterns.append((line, negated, dir_only))
        return cls(patterns)

    def _matches(self, pattern: str, rel_path: str, is_dir: bool) -> bool:
        if "/" in pattern:
            return fnmatch.fnmatch(rel_path, pattern) or fnmatch.fnmatch(
                rel_path, pattern + "/**"
            )
        # No slash: the pattern matches a file or dir name at any depth.
        name = os.path.basename(rel_path)
        if fnmatch.fnmatch(name, pattern):
            return True
        return fnmatch.fnmatch(rel_path, pattern)

    def is_ignored(self, rel_path: str, is_dir: bool = False) -> bool:
        """True if the last matching pattern says to ignore this path."""
        ignored = False
        for pattern, negated, dir_only in self.patterns:
            if dir_only and not is_dir:
                # A dir-only pattern still ignores everything under the dir,
                # so match the path's parent directories too.
                parts = rel_path.split(os.sep)
                if not any(
                    self._matches(pattern, os.sep.join(parts[: i + 1]), True)
                    for i in range(len(parts))
                ):
                    continue
            elif not self._matches(pattern, rel_path, is_dir):
                continue
            ignored = not negated
        return ignored
