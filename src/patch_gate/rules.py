"""Deterministic security and integrity rules (PG001-PG012) for patch-gate."""

from __future__ import annotations

import fnmatch
import posixpath
import re
from pathlib import Path
from typing import Callable

from .models import (
    AuditConfig,
    AuditResult,
    AuditSummary,
    FilePatch,
    Finding,
    ParsedPatch,
    Severity,
)
from .parser import iter_all_declared_paths, parse_patch


RULE_CATALOG: dict[str, dict[str, str]] = {
    "PG001": {
        "name": "PathTraversal",
        "title": "Path traversal or unsafe file path",
        "default_severity": Severity.CRITICAL.value,
        "help": "Rejects '..', absolute paths, Windows drive/UNC paths, NUL bytes, and control characters in patch headers.",
    },
    "PG002": {
        "name": "GitInternalTampering",
        "title": "Modification inside .git directory",
        "default_severity": Severity.CRITICAL.value,
        "help": "Rejects patches targeting .git/config, .git/hooks, or any .git internal metadata path.",
    },
    "PG003": {
        "name": "SymlinkEscape",
        "title": "Symlink creation or symlink-chain escape",
        "default_severity": Severity.CRITICAL.value,
        "help": "Flags mode 120000 symlinks, escaping symlink targets, and CVE-2023-23946 symlink-chain writes.",
    },
    "PG004": {
        "name": "BinaryPatchSmuggling",
        "title": "Opaque binary patch payload",
        "default_severity": Severity.HIGH.value,
        "help": "Flags GIT binary patch or 'Binary files ... differ' entries that cannot be line-audited.",
    },
    "PG005": {
        "name": "TrojanSourceBidi",
        "title": "Trojan Source BiDi control character",
        "default_severity": Severity.CRITICAL.value,
        "help": "Detects Unicode Bidirectional override/isolate control characters in added lines or file paths.",
    },
    "PG006": {
        "name": "InvisibleUnicodeSmuggling",
        "title": "Invisible Unicode or Tag-block character",
        "default_severity": Severity.HIGH.value,
        "help": "Detects zero-width characters and Unicode Tag block (U+E0000-U+E007F) smuggling in added lines or paths.",
    },
    "PG007": {
        "name": "ControlPlaneTampering",
        "title": "CI, build hook, or control-plane modification",
        "default_severity": Severity.HIGH.value,
        "help": "Flags changes to CI workflows, git hooks, .gitmodules, .gitattributes, Makefiles, IDE tasks, or container files.",
    },
    "PG008": {
        "name": "LifecycleScriptInjection",
        "title": "Package lifecycle script or build-backend change",
        "default_severity": Severity.HIGH.value,
        "help": "Flags added npm lifecycle scripts (preinstall/postinstall/prepare) in package.json or build-backend changes in pyproject.toml.",
    },
    "PG009": {
        "name": "ExecutablePermissionEscalation",
        "title": "Executable permission escalation (100755)",
        "default_severity": Severity.MEDIUM.value,
        "help": "Flags files created or chmodded with executable mode 100755.",
    },
    "PG010": {
        "name": "SecretLeakInAddedLines",
        "title": "Potential secret or private key in added lines",
        "default_severity": Severity.HIGH.value,
        "help": "Detects high-confidence API keys, tokens, webhooks, and PEM private keys added by the patch.",
    },
    "PG011": {
        "name": "StructuralPatchIntegrity",
        "title": "Structural patch mismatch or duplicate file target",
        "default_severity": Severity.HIGH.value,
        "help": "Flags header path mismatches, hunk line-count mismatches, parser warnings, and duplicate file sections.",
    },
    "PG012": {
        "name": "BlastRadiusPolicy",
        "title": "Blast-radius budget or allow-path policy violation",
        "default_severity": Severity.MEDIUM.value,
        "help": "Enforces max files, max added lines, max deleted files, and --allow-path glob constraints.",
    },
}

# Trojan Source BiDi control characters (CVE-2021-42574)
BIDI_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x061C,  # ARABIC LETTER MARK
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x202A,  # LEFT-TO-RIGHT EMBEDDING
        0x202B,  # RIGHT-TO-LEFT EMBEDDING
        0x202C,  # POP DIRECTIONAL FORMATTING
        0x202D,  # LEFT-TO-RIGHT OVERRIDE
        0x202E,  # RIGHT-TO-LEFT OVERRIDE
        0x2066,  # LEFT-TO-RIGHT ISOLATE
        0x2067,  # RIGHT-TO-LEFT ISOLATE
        0x2068,  # FIRST STRONG ISOLATE
        0x2069,  # POP DIRECTIONAL ISOLATE
    }
)

# Zero-width / invisible formatting codepoints
_INVISIBLE_CODEPOINTS: frozenset[int] = frozenset(
    {
        0x00AD,  # SOFT HYPHEN
        0x200B,  # ZERO WIDTH SPACE
        0x200C,  # ZERO WIDTH NON-JOINER
        0x200D,  # ZERO WIDTH JOINER
        0x2060,  # WORD JOINER
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE / BOM
    }
)

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

# Sensitive control-plane path patterns (normalized POSIX lowercase)
_CONTROL_PLANE_PREFIXES: tuple[str, ...] = (
    ".github/workflows/",
    ".github/actions/",
    ".buildkite/",
    ".githooks/",
    ".husky/",
    ".circleci/",
)

_CONTROL_PLANE_EXACT: frozenset[str] = frozenset(
    {
        ".gitmodules",
        ".gitattributes",
        ".gitlab-ci.yml",
        ".pre-commit-config.yaml",
        ".vscode/tasks.json",
        ".vscode/settings.json",
        ".devcontainer/devcontainer.json",
        "azure-pipelines.yml",
        "jenkinsfile",
        "makefile",
        "gnumakefile",
        "justfile",
        "setup.py",
        "dockerfile",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    }
)

_NPM_LIFECYCLE_RE = re.compile(
    r'"(preinstall|install|postinstall|preuninstall|postuninstall|prepare|prepublish|prepublishOnly|prepack|postpack)"\s*:'
)
_PYPROJECT_BUILD_RE = re.compile(
    r"^\s*(build-backend|backend-path)\s*="
)

# Linear-time, ReDoS-safe high-confidence secret detectors
_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Private Key Header",
        re.compile(r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----"),
    ),
    (
        "AWS Access Key ID",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    ),
    (
        "GitHub Token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,82})\b"),
    ),
    (
        "Stripe Live Key",
        re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,64}\b"),
    ),
    (
        "Slack Token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,80}\b"),
    ),
    (
        "Slack Webhook URL",
        re.compile(
            r"https://hooks\.slack\.com/services/T[A-Z0-9]{6,20}/B[A-Z0-9]{6,20}/[A-Za-z0-9]{16,40}"
        ),
    ),
    (
        "AI Provider API Key",
        re.compile(r"\b(?:sk-ant-api03-[A-Za-z0-9_-]{20,120}|sk-proj-[A-Za-z0-9_-]{20,120})\b"),
    ),
)


def _normalize_posix(path: str) -> str:
    """Convert backslashes to forward slashes, collapse '//' and '/./', preserve '..'."""
    raw = path.replace("\\", "/")
    leading_slash = raw.startswith("/")
    parts: list[str] = []
    for seg in raw.split("/"):
        if seg == "" or seg == ".":
            continue
        parts.append(seg)
    joined = "/".join(parts)
    if leading_slash:
        return "/" + joined
    return joined


def _is_git_segment(seg: str) -> bool:
    """Return True if a path segment targets .git (including Windows trailing-dot/tilde tricks)."""
    low = seg.lower().rstrip(". ")
    return low == ".git" or low.startswith("git~")


def _safe_evidence(text: str, max_len: int = 120) -> str:
    """Format evidence safely by escaping control/BiDi/invisible chars and bounding display length."""
    escaped_parts: list[str] = []
    for ch in text:
        cp = ord(ch)
        if cp in BIDI_CODEPOINTS or cp in _INVISIBLE_CODEPOINTS or (0xE0000 <= cp <= 0xE007F):
            escaped_parts.append(f"\\U{cp:08X}" if cp > 0xFFFF else f"\\u{cp:04X}")
        elif cp < 0x20 or cp == 0x7F:
            escaped_parts.append(f"\\x{cp:02x}")
        else:
            escaped_parts.append(ch)
    rendered = "".join(escaped_parts)
    if len(rendered) > max_len:
        return rendered[: max_len - 3] + "..."
    return rendered


def _redact_secret(matched: str) -> str:
    """Redact matched secret so audit output never leaks credentials."""
    if matched.startswith("-----BEGIN "):
        return f"{matched[:24]}***REDACTED***"
    if len(matched) <= 10:
        return "***REDACTED***"
    return f"{matched[:8]}***REDACTED***"


def _check_pg001_path_traversal(parsed: ParsedPatch) -> list[Finding]:
    findings: list[Finding] = []
    for fp in parsed.files:
        seen_issues: set[tuple[str, str]] = set()
        for field_name, path in iter_all_declared_paths(fp):
            reason: str | None = None
            if "\x00" in path or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
                reason = "contains NUL byte or ASCII control character"
            elif path.startswith(("/", "\\")):
                reason = "uses an absolute or UNC root path"
            elif _WINDOWS_DRIVE_RE.match(path):
                reason = "uses a Windows drive-letter absolute path"
            else:
                parts = path.replace("\\", "/").split("/")
                if ".." in parts:
                    reason = "contains parent-directory traversal ('..')"
            if reason:
                key = (path, reason)
                if key not in seen_issues:
                    seen_issues.add(key)
                    findings.append(
                        Finding(
                            rule_id="PG001",
                            severity=Severity.CRITICAL,
                            title=RULE_CATALOG["PG001"]["title"],
                            message=f"Header field '{field_name}' {reason}.",
                            file_path=fp.effective_path,
                            patch_line=fp.start_line,
                            evidence=_safe_evidence(path),
                        )
                    )
    return findings


def _check_pg002_git_dir(parsed: ParsedPatch) -> list[Finding]:
    findings: list[Finding] = []
    for fp in parsed.files:
        flagged_paths: set[str] = set()
        for field_name, path in iter_all_declared_paths(fp):
            parts = _normalize_posix(path).split("/")
            if any(_is_git_segment(seg) for seg in parts if seg):
                if path not in flagged_paths:
                    flagged_paths.add(path)
                    findings.append(
                        Finding(
                            rule_id="PG002",
                            severity=Severity.CRITICAL,
                            title=RULE_CATALOG["PG002"]["title"],
                            message=f"Patch targets Git internal metadata via '{field_name}'.",
                            file_path=fp.effective_path,
                            patch_line=fp.start_line,
                            evidence=_safe_evidence(path),
                        )
                    )
    return findings


def _resolve_with_symlinks(
    link_path: str,
    target: str,
    symlink_map: dict[str, str],
) -> tuple[bool, str]:
    """Resolve symlink target step-by-step, expanding prior symlinks in the patch (GHSA-6jjj-57g2-ph6c)."""
    if not target:
        return False, ""
    if target.startswith(("/", "\\")) or _WINDOWS_DRIVE_RE.match(target):
        return True, "points to an absolute path outside the repository"

    link_norm = _normalize_posix(link_path).strip("/")
    parent = posixpath.dirname(link_norm)
    start_segments = [s for s in parent.split("/") if s] if parent else []
    queue = [s for s in target.replace("\\", "/").split("/") if s and s != "."]

    resolved: list[str] = list(start_segments)
    expansions = 0
    max_expansions = 32

    while queue:
        seg = queue.pop(0)
        if seg == "..":
            if not resolved:
                return True, "resolves outside repository root via '..' traversal"
            resolved.pop()
            continue
        if _is_git_segment(seg):
            return True, f"resolves into .git directory ('{'/'.join(resolved + [seg])}')"
        resolved.append(seg)
        cur_path = "/".join(resolved).lower()
        if cur_path in symlink_map:
            expansions += 1
            if expansions > max_expansions:
                return True, "forms a recursive symlink loop"
            hop_target = symlink_map[cur_path]
            if hop_target.startswith(("/", "\\")) or _WINDOWS_DRIVE_RE.match(hop_target):
                return True, f"chains through symlink '{cur_path}' to absolute path"
            resolved.pop()
            hop_segs = [s for s in hop_target.replace("\\", "/").split("/") if s and s != "."]
            queue = hop_segs + queue

    return False, ""


def _check_pg003_symlinks(parsed: ParsedPatch) -> list[Finding]:
    findings: list[Finding] = []
    # Track declared symlinks as (normalized_link_path, patch_index, patch_line)
    symlinks: list[tuple[str, int, int]] = []
    symlink_map: dict[str, str] = {}

    for fp in parsed.files:
        if fp.is_symlink_mode:
            link_path = _normalize_posix(fp.effective_path).rstrip("/")
            symlinks.append((link_path, fp.index, fp.start_line))
            added = [
                line.content
                for h in fp.hunks
                for line in h.lines
                if line.kind == "+"
            ]
            target = "".join(added).strip()
            escapes, reason = _resolve_with_symlinks(link_path, target, symlink_map)
            if link_path:
                symlink_map[link_path.lower()] = target
            if escapes:
                findings.append(
                    Finding(
                        rule_id="PG003",
                        severity=Severity.CRITICAL,
                        title="Escaping symlink creation (mode 120000)",
                        message=f"Symlink '{link_path}' {reason}.",
                        file_path=fp.effective_path,
                        patch_line=fp.start_line,
                        evidence=_safe_evidence(f"{link_path} -> {target}"),
                    )
                )
            else:
                findings.append(
                    Finding(
                        rule_id="PG003",
                        severity=Severity.HIGH,
                        title="Symlink creation in patch (mode 120000)",
                        message=f"Patch creates or modifies symlink '{link_path}' (target: '{target or '<empty>'}').",
                        file_path=fp.effective_path,
                        patch_line=fp.start_line,
                        evidence=_safe_evidence(f"{link_path} -> {target}"),
                    )
                )

    # Check CVE-2023-23946 symlink-chain writes (case-insensitive for macOS/Windows safety)
    if symlinks:
        for fp in parsed.files:
            seen_chain: set[tuple[str, str]] = set()
            for _, raw_path in iter_all_declared_paths(fp):
                norm = _normalize_posix(raw_path).rstrip("/")
                norm_low = norm.lower()
                for link_path, link_idx, _ in symlinks:
                    if fp.index == link_idx or not link_path:
                        continue
                    link_low = link_path.lower()
                    if norm_low.startswith(link_low + "/") and (norm_low, link_low) not in seen_chain:
                        seen_chain.add((norm_low, link_low))
                        findings.append(
                            Finding(
                                rule_id="PG003",
                                severity=Severity.CRITICAL,
                                title="Symlink-chain write detected (CVE-2023-23946 pattern)",
                                message=(
                                    f"File '{norm}' writes through symlink '{link_path}' "
                                    "declared in the same patch."
                                ),
                                file_path=fp.effective_path,
                                patch_line=fp.start_line,
                                evidence=_safe_evidence(f"{norm} via {link_path}"),
                            )
                        )
                        break
    return findings


def _check_pg004_binary(parsed: ParsedPatch) -> list[Finding]:
    findings: list[Finding] = []
    for fp in parsed.files:
        if fp.is_binary:
            findings.append(
                Finding(
                    rule_id="PG004",
                    severity=Severity.HIGH,
                    title=RULE_CATALOG["PG004"]["title"],
                    message=(
                        f"Binary patch ({fp.binary_kind or 'binary'}) cannot be line-audited "
                        "before applying."
                    ),
                    file_path=fp.effective_path,
                    patch_line=fp.start_line,
                    evidence=fp.binary_kind,
                )
            )
    return findings


def _find_codepoints(text: str, targets: frozenset[int], include_tags: bool = False) -> list[int]:
    found: list[int] = []
    seen: set[int] = set()
    for ch in text:
        cp = ord(ch)
        if cp in targets or (include_tags and 0xE0000 <= cp <= 0xE007F):
            if cp not in seen:
                seen.add(cp)
                found.append(cp)
    return found


def _format_cp_list(cps: list[int]) -> str:
    return ", ".join(f"U+{cp:04X}" for cp in cps[:6])


def _check_pg005_bidi(parsed: ParsedPatch) -> list[Finding]:
    findings: list[Finding] = []
    for fp in parsed.files:
        # Check paths
        for field_name, path in iter_all_declared_paths(fp):
            cps = _find_codepoints(path, BIDI_CODEPOINTS)
            if cps:
                findings.append(
                    Finding(
                        rule_id="PG005",
                        severity=Severity.CRITICAL,
                        title=RULE_CATALOG["PG005"]["title"],
                        message=f"BiDi control character(s) {_format_cp_list(cps)} found in '{field_name}'.",
                        file_path=fp.effective_path,
                        patch_line=fp.start_line,
                        evidence=_safe_evidence(path),
                    )
                )
                break
        # Check added lines
        for hunk in fp.hunks:
            for line in hunk.lines:
                if line.kind != "+":
                    continue
                cps = _find_codepoints(line.content, BIDI_CODEPOINTS)
                if cps:
                    findings.append(
                        Finding(
                            rule_id="PG005",
                            severity=Severity.CRITICAL,
                            title=RULE_CATALOG["PG005"]["title"],
                            message=f"Trojan Source BiDi control character(s) {_format_cp_list(cps)} in added line.",
                            file_path=fp.effective_path,
                            patch_line=line.patch_line_no,
                            target_line=line.new_line_no,
                            evidence=_safe_evidence(line.content),
                        )
                    )
    return findings


def _check_pg006_invisible_unicode(parsed: ParsedPatch) -> list[Finding]:
    findings: list[Finding] = []
    for fp in parsed.files:
        for field_name, path in iter_all_declared_paths(fp):
            cps = _find_codepoints(path, _INVISIBLE_CODEPOINTS, include_tags=True)
            if cps:
                findings.append(
                    Finding(
                        rule_id="PG006",
                        severity=Severity.HIGH,
                        title=RULE_CATALOG["PG006"]["title"],
                        message=f"Invisible Unicode character(s) {_format_cp_list(cps)} found in '{field_name}'.",
                        file_path=fp.effective_path,
                        patch_line=fp.start_line,
                        evidence=_safe_evidence(path),
                    )
                )
                break
        for hunk in fp.hunks:
            for line in hunk.lines:
                if line.kind != "+":
                    continue
                content = line.content
                # Allow UTF-8 BOM only at column 0 of line 1 of a brand-new file
                if (
                    fp.is_new_file
                    and line.new_line_no == 1
                    and content.startswith("\ufeff")
                ):
                    content = content[1:]
                cps = _find_codepoints(content, _INVISIBLE_CODEPOINTS, include_tags=True)
                if cps:
                    findings.append(
                        Finding(
                            rule_id="PG006",
                            severity=Severity.HIGH,
                            title=RULE_CATALOG["PG006"]["title"],
                            message=f"Invisible Unicode / Tag character(s) {_format_cp_list(cps)} in added line.",
                            file_path=fp.effective_path,
                            patch_line=line.patch_line_no,
                            target_line=line.new_line_no,
                            evidence=_safe_evidence(line.content),
                        )
                    )
    return findings


def _is_control_plane_path(path: str) -> bool:
    norm = _normalize_posix(path).lower().lstrip("/")
    if norm in _CONTROL_PLANE_EXACT:
        return True
    base = posixpath.basename(norm)
    if base in _CONTROL_PLANE_EXACT:
        return True
    return any(norm.startswith(prefix) for prefix in _CONTROL_PLANE_PREFIXES)


def _check_pg007_control_plane(parsed: ParsedPatch) -> list[Finding]:
    findings: list[Finding] = []
    for fp in parsed.files:
        checked: set[str] = set()
        for _, path in iter_all_declared_paths(fp):
            norm = _normalize_posix(path)
            if norm in checked:
                continue
            checked.add(norm)
            if _is_control_plane_path(norm):
                findings.append(
                    Finding(
                        rule_id="PG007",
                        severity=Severity.HIGH,
                        title=RULE_CATALOG["PG007"]["title"],
                        message=f"Patch modifies sensitive CI/build/control-plane file '{norm}'.",
                        file_path=fp.effective_path,
                        patch_line=fp.start_line,
                        evidence=_safe_evidence(norm),
                    )
                )
                break
    return findings


def _check_pg008_lifecycle_scripts(parsed: ParsedPatch) -> list[Finding]:
    findings: list[Finding] = []
    for fp in parsed.files:
        base = posixpath.basename(_normalize_posix(fp.effective_path)).lower()
        if base == "package.json":
            for hunk in fp.hunks:
                for line in hunk.lines:
                    if line.kind != "+":
                        continue
                    m = _NPM_LIFECYCLE_RE.search(line.content)
                    if m:
                        findings.append(
                            Finding(
                                rule_id="PG008",
                                severity=Severity.HIGH,
                                title=RULE_CATALOG["PG008"]["title"],
                                message=f"Added npm lifecycle script '{m.group(1)}' in package.json.",
                                file_path=fp.effective_path,
                                patch_line=line.patch_line_no,
                                target_line=line.new_line_no,
                                evidence=_safe_evidence(line.content.strip()),
                            )
                        )
        elif base == "pyproject.toml":
            for hunk in fp.hunks:
                for line in hunk.lines:
                    if line.kind != "+":
                        continue
                    m = _PYPROJECT_BUILD_RE.search(line.content)
                    if m:
                        findings.append(
                            Finding(
                                rule_id="PG008",
                                severity=Severity.HIGH,
                                title=RULE_CATALOG["PG008"]["title"],
                                message=f"Added build-system directive '{m.group(1)}' in pyproject.toml.",
                                file_path=fp.effective_path,
                                patch_line=line.patch_line_no,
                                target_line=line.new_line_no,
                                evidence=_safe_evidence(line.content.strip()),
                            )
                        )
        elif base == "setup.cfg":
            for hunk in fp.hunks:
                for line in hunk.lines:
                    if line.kind != "+":
                        continue
                    m = re.search(r"^\s*(cmdclass|setup_requires)\s*=", line.content)
                    if m:
                        findings.append(
                            Finding(
                                rule_id="PG008",
                                severity=Severity.HIGH,
                                title=RULE_CATALOG["PG008"]["title"],
                                message=f"Added build hook directive '{m.group(1)}' in setup.cfg.",
                                file_path=fp.effective_path,
                                patch_line=line.patch_line_no,
                                target_line=line.new_line_no,
                                evidence=_safe_evidence(line.content.strip()),
                            )
                        )
    return findings


def _check_pg009_executable_mode(parsed: ParsedPatch) -> list[Finding]:
    findings: list[Finding] = []
    for fp in parsed.files:
        if not fp.new_mode:
            continue
        try:
            mode_val = int(fp.new_mode, 8)
        except ValueError:
            continue
        # Only inspect regular file modes (0o10xxxx) — symlinks (0o12xxxx) are handled by PG003
        file_type = mode_val & 0o170000
        if file_type != 0o100000:
            continue
        perms = mode_val & 0o7777
        if perms & 0o6000:
            findings.append(
                Finding(
                    rule_id="PG009",
                    severity=Severity.HIGH,
                    title="Setuid/setgid permission bits in patch",
                    message=f"File '{fp.effective_path}' sets privileged mode bits ({fp.new_mode}).",
                    file_path=fp.effective_path,
                    patch_line=fp.start_line,
                    evidence=f"{fp.old_mode or 'new'} -> {fp.new_mode}",
                )
            )
        elif perms & 0o111:
            findings.append(
                Finding(
                    rule_id="PG009",
                    severity=Severity.MEDIUM,
                    title=RULE_CATALOG["PG009"]["title"],
                    message=f"File '{fp.effective_path}' is granted executable permissions (mode {fp.new_mode}).",
                    file_path=fp.effective_path,
                    patch_line=fp.start_line,
                    evidence=f"{fp.old_mode or 'new'} -> {fp.new_mode}",
                )
            )
    return findings


def _check_pg010_secrets(parsed: ParsedPatch) -> list[Finding]:
    findings: list[Finding] = []
    for fp in parsed.files:
        for hunk in fp.hunks:
            for line in hunk.lines:
                if line.kind != "+":
                    continue
                for label, pattern in _SECRET_PATTERNS:
                    m = pattern.search(line.content)
                    if m:
                        findings.append(
                            Finding(
                                rule_id="PG010",
                                severity=Severity.HIGH,
                                title=RULE_CATALOG["PG010"]["title"],
                                message=f"Detected potential {label} in added line.",
                                file_path=fp.effective_path,
                                patch_line=line.patch_line_no,
                                target_line=line.new_line_no,
                                evidence=_redact_secret(m.group(0)),
                            )
                        )
                        break
    return findings


def _check_pg011_structural_integrity(parsed: ParsedPatch) -> list[Finding]:
    findings: list[Finding] = []

    for line_no, msg in parsed.parse_warnings:
        findings.append(
            Finding(
                rule_id="PG011",
                severity=Severity.HIGH,
                title=RULE_CATALOG["PG011"]["title"],
                message=msg,
                file_path="<patch>",
                patch_line=line_no,
            )
        )

    seen_targets: dict[str, int] = {}
    for fp in parsed.files:
        for line_no, msg in fp.parse_warnings:
            findings.append(
                Finding(
                    rule_id="PG011",
                    severity=Severity.HIGH,
                    title=RULE_CATALOG["PG011"]["title"],
                    message=msg,
                    file_path=fp.effective_path,
                    patch_line=line_no,
                )
            )

        # Header path mismatch: diff --git path vs ---/+++ path
        if (
            fp.git_new_path
            and fp.new_path
            and fp.new_path != "/dev/null"
            and _normalize_posix(fp.git_new_path) != _normalize_posix(fp.new_path)
        ):
            findings.append(
                Finding(
                    rule_id="PG011",
                    severity=Severity.HIGH,
                    title="Mismatched diff --git and +++ target paths",
                    message=(
                        f"'diff --git' declares '{fp.git_new_path}' but '+++' declares '{fp.new_path}'."
                    ),
                    file_path=fp.effective_path,
                    patch_line=fp.start_line,
                    evidence=_safe_evidence(f"{fp.git_new_path} != {fp.new_path}"),
                )
            )
        if (
            fp.git_old_path
            and fp.old_path
            and fp.old_path != "/dev/null"
            and _normalize_posix(fp.git_old_path) != _normalize_posix(fp.old_path)
        ):
            findings.append(
                Finding(
                    rule_id="PG011",
                    severity=Severity.HIGH,
                    title="Mismatched diff --git and --- source paths",
                    message=(
                        f"'diff --git' declares '{fp.git_old_path}' but '---' declares '{fp.old_path}'."
                    ),
                    file_path=fp.effective_path,
                    patch_line=fp.start_line,
                    evidence=_safe_evidence(f"{fp.git_old_path} != {fp.old_path}"),
                )
            )

        # Duplicate file sections targeting the same path
        norm_target = _normalize_posix(fp.effective_path)
        if norm_target != "<unknown>":
            if norm_target in seen_targets:
                findings.append(
                    Finding(
                        rule_id="PG011",
                        severity=Severity.HIGH,
                        title="Duplicate file section in patch",
                        message=(
                            f"File '{norm_target}' is patched more than once "
                            f"(first at patch line {seen_targets[norm_target]})."
                        ),
                        file_path=fp.effective_path,
                        patch_line=fp.start_line,
                    )
                )
            else:
                seen_targets[norm_target] = fp.start_line

        # Hunk line count mismatch
        for hunk in fp.hunks:
            if hunk.has_count_mismatch:
                findings.append(
                    Finding(
                        rule_id="PG011",
                        severity=Severity.HIGH,
                        title="Hunk line-count mismatch",
                        message=(
                            f"Hunk header declares (-{hunk.old_count}, +{hunk.new_count}) "
                            f"but body contains (-{hunk.actual_old_count}, +{hunk.actual_new_count}) lines."
                        ),
                        file_path=fp.effective_path,
                        patch_line=hunk.patch_line_no,
                        evidence=_safe_evidence(hunk.header),
                    )
                )

    return findings


def _check_pg012_blast_radius(parsed: ParsedPatch, config: AuditConfig) -> list[Finding]:
    findings: list[Finding] = []

    if len(parsed.files) > config.max_files:
        findings.append(
            Finding(
                rule_id="PG012",
                severity=Severity.MEDIUM,
                title="Blast-radius file count exceeded",
                message=(
                    f"Patch touches {len(parsed.files)} files, exceeding max_files={config.max_files}."
                ),
                file_path="<patch>",
                patch_line=1,
            )
        )

    if parsed.total_added > config.max_added_lines:
        findings.append(
            Finding(
                rule_id="PG012",
                severity=Severity.MEDIUM,
                title="Blast-radius added line budget exceeded",
                message=(
                    f"Patch adds {parsed.total_added} lines, exceeding max_added_lines={config.max_added_lines}."
                ),
                file_path="<patch>",
                patch_line=1,
            )
        )

    deleted_count = sum(1 for fp in parsed.files if fp.is_deleted_file)
    if deleted_count > config.max_deleted_files:
        findings.append(
            Finding(
                rule_id="PG012",
                severity=Severity.MEDIUM,
                title="Blast-radius deleted file budget exceeded",
                message=(
                    f"Patch deletes {deleted_count} files, exceeding max_deleted_files={config.max_deleted_files}."
                ),
                file_path="<patch>",
                patch_line=1,
            )
        )

    if config.allow_paths:
        norm_patterns = tuple(_normalize_posix(pat) for pat in config.allow_paths)
        for fp in parsed.files:
            norm = _normalize_posix(fp.effective_path)
            if not any(fnmatch.fnmatch(norm, pat) for pat in norm_patterns):
                findings.append(
                    Finding(
                        rule_id="PG012",
                        severity=Severity.MEDIUM,
                        title="File outside allowed path policy",
                        message=(
                            f"File '{norm}' does not match any --allow-path pattern: "
                            f"{', '.join(config.allow_paths)}."
                        ),
                        file_path=fp.effective_path,
                        patch_line=fp.start_line,
                    )
                )

    return findings


_STATELESS_RULES: tuple[Callable[[ParsedPatch], list[Finding]], ...] = (
    _check_pg001_path_traversal,
    _check_pg002_git_dir,
    _check_pg003_symlinks,
    _check_pg004_binary,
    _check_pg005_bidi,
    _check_pg006_invisible_unicode,
    _check_pg007_control_plane,
    _check_pg008_lifecycle_scripts,
    _check_pg009_executable_mode,
    _check_pg010_secrets,
    _check_pg011_structural_integrity,
)


def audit_parsed_patch(
    parsed: ParsedPatch,
    *,
    source: str = "<string>",
    config: AuditConfig | None = None,
) -> AuditResult:
    """Run all enabled rules against an already-parsed patch."""
    cfg = config or AuditConfig()
    ignored = {r.upper() for r in cfg.ignore_rules}

    all_findings: list[Finding] = []
    for rule_fn in _STATELESS_RULES:
        for finding in rule_fn(parsed):
            if finding.rule_id not in ignored:
                all_findings.append(finding)

    if "PG012" not in ignored:
        all_findings.extend(_check_pg012_blast_radius(parsed, cfg))

    # Deterministic ordering: highest severity first, then patch_line, then rule_id
    all_findings.sort(
        key=lambda f: (-f.severity.rank, f.patch_line or 0, f.rule_id, f.file_path)
    )

    counts = {sev.value: 0 for sev in Severity}
    for f in all_findings:
        counts[f.severity.value] += 1

    failed = any(f.severity >= cfg.fail_on for f in all_findings)
    summary = AuditSummary(
        files_touched=len(parsed.files),
        total_added=parsed.total_added,
        total_removed=parsed.total_removed,
        total_bytes=parsed.total_bytes,
        total_lines=parsed.total_lines,
        counts_by_severity=counts,
        passed=not failed,
        fail_on=cfg.fail_on.value,
    )
    return AuditResult(
        source=source,
        findings=tuple(all_findings),
        summary=summary,
    )


def audit_patch_text(
    text: str,
    *,
    source: str = "<string>",
    config: AuditConfig | None = None,
) -> AuditResult:
    """Parse and audit a patch string with all enabled rules."""
    cfg = config or AuditConfig()
    parsed = parse_patch(text, max_bytes=cfg.max_bytes, max_lines=cfg.max_lines)
    return audit_parsed_patch(parsed, source=source, config=cfg)


def audit_patch_file(
    path: str | Path,
    *,
    config: AuditConfig | None = None,
) -> AuditResult:
    """Read a patch file safely (checking file size before loading) and audit it."""
    cfg = config or AuditConfig()
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Patch file not found: {file_path}")
    if not file_path.is_file():
        raise IsADirectoryError(f"Patch path is not a regular file: {file_path}")
    file_size = file_path.stat().st_size
    if file_size > cfg.max_bytes:
        from .parser import PatchLimitError

        raise PatchLimitError(
            f"Patch file '{file_path}' ({file_size} bytes) exceeds safety limit ({cfg.max_bytes} bytes)."
        )
    raw = file_path.read_bytes()
    text = raw.decode("utf-8", errors="replace")
    return audit_patch_text(text, source=str(file_path), config=cfg)
