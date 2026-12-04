"""The scanner: walk a tree, read files, match rules, report findings.

Design notes:

- Files are read as text with errors replaced, one file at a time, so
  a weird file can't kill the whole scan.
- Binary files (a NUL byte in the first 8 KiB) and files over the size
  limit are skipped, not scanned — a secret in a 200 MB minified bundle
  is a job for a different tool, and pretending otherwise just adds noise.
- Lines longer than 2,000 characters are skipped: minified lines
  produce floods of false positives and unreadable output.
- Findings from two rules that overlap on the same line are deduped —
  the more specific rule wins, because rules are ordered specific-first.
"""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field

from .allowlist import Allowlist
from .entropy import is_suspicious_string
from .ignore import Gitignore
from .rules import ENTROPY_RULE_ID, RULES, Rule, get_rule, is_placeholder

# Directories that are never worth scanning. `.git` holds the whole
# history (use `git log -p | secretpeek --stdin` for that instead).
ALWAYS_SKIP_DIRS = frozenset(
    {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
     ".tox", "dist", "build", ".eggs", "target"}
)

# A NUL byte in this much of a file means binary.
BINARY_PROBE_BYTES = 8192

# Files bigger than this are skipped (default 1 MB).
DEFAULT_MAX_SIZE = 1_000_000

# Lines longer than this are skipped (minified code).
MAX_LINE_LENGTH = 2000

# Inline suppression: put one of these in a comment on the same line,
# or on the line directly above the secret, and the finding is dropped.
SUPPRESS_MARKERS = ("secretpeek: ignore", "secretpeek:ignore")

# Quoted strings the entropy rule looks at.
QUOTED_STRING = re.compile(r"""["']([A-Za-z0-9_\-/+=]{20,})["']""")


@dataclass
class Finding:
    """One secret found in one file."""

    path: str
    line: int
    column: int
    rule_id: str
    severity: str
    preview: str
    message: str

    def to_dict(self) -> dict:
        return {
            "file": self.path,
            "line": self.line,
            "column": self.column,
            "rule": self.rule_id,
            "severity": self.severity,
            "preview": self.preview,
            "message": self.message,
        }


@dataclass
class ScanResult:
    """Everything a scan found, plus what it skipped."""

    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    skipped_reasons: dict[str, int] = field(default_factory=dict)


@dataclass
class ScanConfig:
    """Options for a scan."""

    root: str = "."
    exclude: tuple[str, ...] = ()
    include_ext: tuple[str, ...] = ()
    max_size: int = DEFAULT_MAX_SIZE
    respect_gitignore: bool = True
    allowlist: Allowlist | None = None
    disabled_rules: frozenset[str] = frozenset()
    min_severity: str = "low"  # "low" | "medium" | "high"
    stdin_name: str = "<stdin>"


SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}


def redact(secret: str) -> str:
    """Show the edges of a secret, hide the middle: AKIA…LE."""
    if len(secret) <= 8:
        return secret[:2] + "…" + secret[-1:] if len(secret) > 3 else "…"
    return secret[:4] + "…" + secret[-2:]


def _spans_overlap(a_start: int, a_end: int, b_start: int, b_end: int) -> bool:
    return a_start < b_end and b_start < a_end


def scan_text(
    text: str,
    path: str,
    config: ScanConfig,
    rules: list[Rule] | None = None,
) -> list[Finding]:
    """Scan one file's text and return its findings."""
    rules = rules if rules is not None else RULES
    allowlist = config.allowlist
    findings: list[Finding] = []
    # (line, start, end) spans already claimed by a finding, for dedupe.
    claimed: list[tuple[int, int, int]] = []

    lines = text.splitlines()
    for lineno, line in enumerate(lines, start=1):
        if len(line) > MAX_LINE_LENGTH:
            continue
        stripped = line.strip()
        # Inline suppression: marker on this line, or on the line above.
        if any(m in line for m in SUPPRESS_MARKERS):
            continue
        if lineno > 1 and any(m in lines[lineno - 2] for m in SUPPRESS_MARKERS):
            continue

        for rule in rules:
            if rule.id in config.disabled_rules:
                continue
            if allowlist is not None and allowlist.is_rule_disabled(rule.id):
                continue
            for match in rule.compiled.finditer(line):
                start, end = match.span(rule.group) if rule.group else match.span()
                if any(
                    ln == lineno and _spans_overlap(start, end, s, e)
                    for ln, s, e in claimed
                ):
                    continue
                value = match.group(rule.group)
                if rule.id == "password-assign" and is_placeholder(value):
                    continue
                if allowlist is not None and allowlist.is_finding_allowed(
                    path, lineno, rule.id
                ):
                    continue
                if SEVERITY_RANK[rule.severity] < SEVERITY_RANK[config.min_severity]:
                    continue
                findings.append(
                    Finding(
                        path=path,
                        line=lineno,
                        column=start + 1,
                        rule_id=rule.id,
                        severity=rule.severity,
                        preview=redact(value),
                        message=rule.description,
                    )
                )
                claimed.append((lineno, start, end))

        # Generic entropy pass: long random-looking quoted strings no
        # fixed rule knows about. Runs after the specific rules so its
        # spans never shadow a real match.
        if ENTROPY_RULE_ID not in config.disabled_rules and not (
            allowlist is not None
            and allowlist.is_rule_disabled(ENTROPY_RULE_ID)
        ):
            for match in QUOTED_STRING.finditer(line):
                value = match.group(1)
                start, end = match.span(1)
                if any(
                    ln == lineno and _spans_overlap(start, end, s, e)
                    for ln, s, e in claimed
                ):
                    continue
                if is_placeholder(value) or not is_suspicious_string(value):
                    continue
                if allowlist is not None and allowlist.is_finding_allowed(
                    path, lineno, ENTROPY_RULE_ID
                ):
                    continue
                if SEVERITY_RANK["medium"] < SEVERITY_RANK[config.min_severity]:
                    continue
                findings.append(
                    Finding(
                        path=path,
                        line=lineno,
                        column=start + 1,
                        rule_id=ENTROPY_RULE_ID,
                        severity="medium",
                        preview=redact(value),
                        message=(
                            "A long, high-entropy string. Could be a key or "
                            "token no built-in rule recognises — or a hash. "
                            "Check it, allowlist it if it's fine."
                        ),
                    )
                )
                claimed.append((lineno, start, end))

    return findings


def _is_binary(path: str) -> bool:
    try:
        with open(path, "rb") as handle:
            return b"\x00" in handle.read(BINARY_PROBE_BYTES)
    except OSError:
        return True  # unreadable counts as skipped, not scanned


def _matches_any(patterns: tuple[str, ...], rel_path: str) -> bool:
    return any(
        fnmatch.fnmatch(rel_path, pat)
        or fnmatch.fnmatch(os.path.basename(rel_path), pat)
        for pat in patterns
    )


def collect_files(root: str, config: ScanConfig) -> tuple[list[str], int]:
    """Walk the tree and return (files to scan, count skipped)."""
    gitignore = Gitignore.from_file(os.path.join(root, ".gitignore"))
    allowlist = config.allowlist
    files: list[str] = []
    skipped = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel_dir = os.path.relpath(dirpath, root)
        # Prune directories we never scan, in place so walk skips them.
        keep: list[str] = []
        for name in dirnames:
            rel = name if rel_dir == "." else os.path.join(rel_dir, name)
            if name in ALWAYS_SKIP_DIRS:
                skipped += 1
                continue
            if config.respect_gitignore and gitignore.is_ignored(rel, is_dir=True):
                skipped += 1
                continue
            if _matches_any(config.exclude, rel):
                skipped += 1
                continue
            keep.append(name)
        dirnames[:] = keep
        for name in filenames:
            rel = name if rel_dir == "." else os.path.join(rel_dir, name)
            full = os.path.join(dirpath, name)
            if config.include_ext and os.path.splitext(name)[1] not in config.include_ext:
                skipped += 1
                continue
            if config.respect_gitignore and gitignore.is_ignored(rel):
                skipped += 1
                continue
            if _matches_any(config.exclude, rel):
                skipped += 1
                continue
            if allowlist is not None and allowlist.is_file_skipped(rel):
                skipped += 1
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                skipped += 1
                continue
            if size > config.max_size:
                skipped += 1
                continue
            if _is_binary(full):
                skipped += 1
                continue
            files.append(full)
    return files, skipped


def scan_path(root: str, config: ScanConfig) -> ScanResult:
    """Scan a directory tree and return the full result."""
    result = ScanResult()
    files, skipped = collect_files(root, config)
    result.files_skipped = skipped
    for full in files:
        rel = os.path.relpath(full, root)
        try:
            with open(full, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            result.files_skipped += 1
            continue
        result.files_scanned += 1
        result.findings.extend(scan_text(text, rel, config))
    result.findings.sort(key=lambda f: (f.path, f.line, f.column))
    return result


def scan_stream(text: str, config: ScanConfig) -> ScanResult:
    """Scan text from stdin (e.g. `git log -p | secretpeek --stdin`)."""
    result = ScanResult(files_scanned=1)
    result.findings = scan_text(text, config.stdin_name, config)
    return result


def scan_files(files: list[str], root: str, config: ScanConfig) -> ScanResult:
    """Scan an explicit list of files (used by --staged)."""
    result = ScanResult()
    for rel in files:
        full = os.path.join(root, rel)
        if not os.path.isfile(full):
            result.files_skipped += 1
            continue
        try:
            with open(full, encoding="utf-8", errors="replace") as handle:
                text = handle.read()
        except OSError:
            result.files_skipped += 1
            continue
        result.files_scanned += 1
        result.findings.extend(scan_text(text, rel, config))
    result.findings.sort(key=lambda f: (f.path, f.line, f.column))
    return result


def staged_files(root: str) -> list[str]:
    """Files staged in git (for --staged). Raises RuntimeError outside a repo."""
    import subprocess

    proc = subprocess.run(
        ["git", "-C", root, "diff", "--cached", "--name-only", "-z"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            "not a git repository (or git is not installed) — "
            "--staged needs a repo with staged changes"
        )
    return [p for p in proc.stdout.split("\0") if p]
