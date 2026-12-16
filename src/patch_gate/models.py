"""Core data models for patch-gate."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Severity levels ordered from lowest to highest."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class PatchLine:
    """A single line inside a unified diff hunk."""

    kind: str  # "+", "-", " ", or "\\"
    content: str
    patch_line_no: int
    old_line_no: int | None
    new_line_no: int | None


@dataclass
class Hunk:
    """A single @@ ... @@ hunk within a FilePatch."""

    old_start: int
    old_count: int
    new_start: int
    new_count: int
    header: str
    patch_line_no: int
    lines: list[PatchLine] = field(default_factory=list)
    actual_old_count: int = 0
    actual_new_count: int = 0

    @property
    def has_count_mismatch(self) -> bool:
        return (
            self.actual_old_count != self.old_count
            or self.actual_new_count != self.new_count
        )


@dataclass
class FilePatch:
    """Parsed representation of a single file section in a patch."""

    index: int
    start_line: int
    git_old_path: str | None = None
    git_new_path: str | None = None
    old_path: str | None = None
    new_path: str | None = None
    rename_from: str | None = None
    rename_to: str | None = None
    copy_from: str | None = None
    copy_to: str | None = None
    old_mode: str | None = None
    new_mode: str | None = None
    is_new_file: bool = False
    is_deleted_file: bool = False
    is_binary: bool = False
    binary_kind: str | None = None  # "git-binary-patch" | "binary-files-differ"
    hunks: list[Hunk] = field(default_factory=list)
    raw_headers: list[tuple[int, str]] = field(default_factory=list)
    parse_warnings: list[tuple[int, str]] = field(default_factory=list)

    @property
    def effective_path(self) -> str:
        """Best-effort display path for this file patch."""
        candidates = (
            self.new_path,
            self.rename_to,
            self.copy_to,
            self.git_new_path,
            self.old_path,
            self.rename_from,
            self.copy_from,
            self.git_old_path,
        )
        for path in candidates:
            if path and path != "/dev/null":
                return path
        return "<unknown>"

    @property
    def added_lines(self) -> int:
        return sum(
            1 for h in self.hunks for line in h.lines if line.kind == "+"
        )

    @property
    def removed_lines(self) -> int:
        return sum(
            1 for h in self.hunks for line in h.lines if line.kind == "-"
        )

    @property
    def is_symlink_mode(self) -> bool:
        return self.new_mode == "120000" or (
            self.old_mode == "120000" and self.new_mode is None and not self.is_deleted_file
        )


@dataclass(frozen=True)
class ParsedPatch:
    """Top-level parsed patch container."""

    files: tuple[FilePatch, ...]
    total_bytes: int
    total_lines: int
    parse_warnings: tuple[tuple[int, str], ...] = ()

    @property
    def total_added(self) -> int:
        return sum(f.added_lines for f in self.files)

    @property
    def total_removed(self) -> int:
        return sum(f.removed_lines for f in self.files)


@dataclass(frozen=True)
class Finding:
    """A single security or integrity finding emitted by a rule."""

    rule_id: str
    severity: Severity
    title: str
    message: str
    file_path: str
    patch_line: int | None = None
    target_line: int | None = None
    evidence: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "title": self.title,
            "message": self.message,
            "file_path": self.file_path,
            "patch_line": self.patch_line,
            "target_line": self.target_line,
            "evidence": self.evidence,
        }


@dataclass(frozen=True)
class AuditConfig:
    """Configuration options controlling parsing and rule thresholds."""

    fail_on: Severity = Severity.HIGH
    ignore_rules: frozenset[str] = frozenset()
    allow_paths: tuple[str, ...] = ()
    max_bytes: int = 10 * 1024 * 1024  # 10 MiB
    max_lines: int = 200_000
    max_files: int = 200
    max_added_lines: int = 5_000
    max_deleted_files: int = 50


@dataclass(frozen=True)
class AuditSummary:
    """Aggregate statistics for an audit run."""

    files_touched: int
    total_added: int
    total_removed: int
    total_bytes: int
    total_lines: int
    counts_by_severity: dict[str, int]
    passed: bool
    fail_on: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "files_touched": self.files_touched,
            "total_added": self.total_added,
            "total_removed": self.total_removed,
            "total_bytes": self.total_bytes,
            "total_lines": self.total_lines,
            "counts_by_severity": dict(self.counts_by_severity),
            "passed": self.passed,
            "fail_on": self.fail_on,
        }


@dataclass(frozen=True)
class AuditResult:
    """Complete result of auditing a patch."""

    source: str
    findings: tuple[Finding, ...]
    summary: AuditSummary

    @property
    def passed(self) -> bool:
        return self.summary.passed

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "summary": self.summary.to_dict(),
            "findings": [f.to_dict() for f in self.findings],
        }
