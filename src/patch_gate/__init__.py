"""patch-gate: Zero-dependency pre-apply security & integrity auditor for unified patches."""

from .formatters import (
    format_github,
    format_json,
    format_markdown,
    format_result,
    format_sarif,
    format_text,
)
from .models import (
    AuditConfig,
    AuditResult,
    AuditSummary,
    FilePatch,
    Finding,
    Hunk,
    ParsedPatch,
    PatchLine,
    Severity,
)
from .parser import PatchLimitError, parse_patch
from .rules import (
    RULE_CATALOG,
    audit_parsed_patch,
    audit_patch_file,
    audit_patch_text,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "RULE_CATALOG",
    "AuditConfig",
    "AuditResult",
    "AuditSummary",
    "FilePatch",
    "Finding",
    "Hunk",
    "ParsedPatch",
    "PatchLimitError",
    "PatchLine",
    "Severity",
    "audit_parsed_patch",
    "audit_patch_file",
    "audit_patch_text",
    "format_github",
    "format_json",
    "format_markdown",
    "format_result",
    "format_sarif",
    "format_text",
    "parse_patch",
]
