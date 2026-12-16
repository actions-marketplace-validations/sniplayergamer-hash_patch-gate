"""Output formatters (text, json, md, sarif 2.1.0, github) for patch-gate."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import quote

from .models import AuditResult, Severity
from .rules import BIDI_CODEPOINTS, RULE_CATALOG

SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
)


def _sanitize_control_and_bidi(value: str) -> str:
    """Escape ASCII/C1 control characters (incl. ANSI ESC, CR, LF, NUL) and BiDi overrides."""
    out: list[str] = []
    for ch in value:
        cp = ord(ch)
        if cp < 0x20 or cp == 0x7F or (0x80 <= cp <= 0x9F):
            out.append(f"\\x{cp:02x}")
        elif cp in BIDI_CODEPOINTS:
            out.append(f"\\u{cp:04X}")
        else:
            out.append(ch)
    return "".join(out)


def _escape_md_cell(value: str) -> str:
    """Escape Markdown table syntax, backticks, HTML angle brackets, and control/BiDi chars."""
    clean = _sanitize_control_and_bidi(value)
    return (
        clean.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("`", "\\`")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _escape_gh_data(value: str) -> str:
    """Escape GitHub Actions workflow command data payload."""
    # Neutralize BiDi overrides first, then apply GitHub workflow command percent-encoding
    neutral = "".join(
        f"\\u{ord(ch):04X}" if ord(ch) in BIDI_CODEPOINTS else ch for ch in value
    )
    return (
        neutral.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
    )


def _escape_gh_prop(value: str) -> str:
    """Escape GitHub Actions workflow command property value."""
    return (
        _escape_gh_data(value)
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def _to_sarif_uri(path: str) -> str:
    """Convert a file path into a valid SARIF 2.1.0 artifactLocation URI."""
    posix = path.replace("\\", "/")
    return quote(posix, safe="/-._~")


def _sarif_level(severity: Severity) -> str:
    if severity in (Severity.CRITICAL, Severity.HIGH):
        return "error"
    if severity == Severity.MEDIUM:
        return "warning"
    return "note"


def format_text(result: AuditResult) -> str:
    """Format audit result as concise, terminal-safe plain text."""
    s = result.summary
    status = "PASS" if s.passed else "FAIL"
    counts = s.counts_by_severity
    lines = [
        f"patch-gate [{status}] {_sanitize_control_and_bidi(result.source)}",
        (
            f"Files: {s.files_touched} | +{s.total_added}/-{s.total_removed} lines | "
            f"critical={counts['critical']} high={counts['high']} "
            f"medium={counts['medium']} low={counts['low']} (fail-on={s.fail_on})"
        ),
    ]
    if not result.findings:
        lines.append("No security or integrity findings.")
        return "\n".join(lines) + "\n"

    lines.append("")
    for f in result.findings:
        safe_path = _sanitize_control_and_bidi(f.file_path)
        loc = safe_path
        if f.patch_line is not None:
            loc = f"{loc} (patch line {f.patch_line}"
            if f.target_line is not None:
                loc += f", target line {f.target_line}"
            loc += ")"
        lines.append(
            f"[{f.severity.value.upper()}] {f.rule_id} {_sanitize_control_and_bidi(f.title)} — {loc}"
        )
        lines.append(f"  {_sanitize_control_and_bidi(f.message)}")
        if f.evidence:
            lines.append(f"  Evidence: {_sanitize_control_and_bidi(f.evidence)}")
    return "\n".join(lines) + "\n"


def format_json(result: AuditResult) -> str:
    """Format audit result as UTF-8 JSON."""
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n"


def format_markdown(result: AuditResult) -> str:
    """Format audit result as PR-comment-ready Markdown."""
    s = result.summary
    badge = "PASS" if s.passed else "FAIL"
    counts = s.counts_by_severity
    lines = [
        f"## patch-gate Report — {badge}",
        "",
        (
            f"- **Source:** `{_escape_md_cell(result.source)}`\n"
            f"- **Scope:** {s.files_touched} files (+{s.total_added} / -{s.total_removed} lines)\n"
            f"- **Findings:** {counts['critical']} critical, {counts['high']} high, "
            f"{counts['medium']} medium, {counts['low']} low (fail threshold: `{s.fail_on}`)"
        ),
        "",
    ]
    if not result.findings:
        lines.append("No security or integrity issues detected.")
        return "\n".join(lines) + "\n"

    lines.append("| Severity | Rule | File | Line | Message |")
    lines.append("| --- | --- | --- | --- | --- |")
    for f in result.findings:
        line_str = str(f.patch_line) if f.patch_line is not None else "-"
        msg = _escape_md_cell(f.message)
        if f.evidence:
            msg += f" (`{_escape_md_cell(f.evidence)}`)"
        lines.append(
            f"| {f.severity.value.upper()} | {f.rule_id} | `{_escape_md_cell(f.file_path)}` | {line_str} | {msg} |"
        )
    return "\n".join(lines) + "\n"


def format_sarif(result: AuditResult, *, version: str = "0.1.0") -> str:
    """Format audit result as SARIF 2.1.0 JSON."""
    rules_payload: list[dict[str, Any]] = []
    for rule_id, meta in sorted(RULE_CATALOG.items()):
        rules_payload.append(
            {
                "id": rule_id,
                "name": meta["name"],
                "shortDescription": {"text": meta["title"]},
                "fullDescription": {"text": meta["help"]},
                "defaultConfiguration": {
                    "level": _sarif_level(Severity(meta["default_severity"]))
                },
            }
        )

    sarif_results: list[dict[str, Any]] = []
    for f in result.findings:
        region: dict[str, Any] = {}
        line_num = f.target_line if f.target_line is not None and f.target_line > 0 else f.patch_line
        if line_num is not None and line_num > 0:
            region["startLine"] = line_num

        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": _to_sarif_uri(f.file_path)},
                **({"region": region} if region else {}),
            }
        }
        msg_text = f.message if not f.evidence else f"{f.message} Evidence: {f.evidence}"
        sarif_results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": msg_text},
                "locations": [location],
                "properties": {
                    "severity": f.severity.value,
                    "patchLine": f.patch_line,
                    "targetLine": f.target_line,
                },
            }
        )

    doc: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "patch-gate",
                        "version": version,
                        "informationUri": "https://github.com/sniplayergamer-hash/patch-gate",
                        "rules": rules_payload,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def format_github(result: AuditResult) -> str:
    """Format findings as GitHub Actions workflow annotations with strict escaping."""
    if not result.findings:
        return ""
    lines: list[str] = []
    for f in result.findings:
        cmd = "error" if f.severity in (Severity.CRITICAL, Severity.HIGH) else "warning"
        props = [f"file={_escape_gh_prop(f.file_path)}"]
        line_num = f.target_line if f.target_line is not None and f.target_line > 0 else f.patch_line
        if line_num is not None and line_num > 0:
            props.append(f"line={line_num}")
        props.append(f"title={_escape_gh_prop(f'{f.rule_id}: {f.title}')}")
        body = f.message if not f.evidence else f"{f.message} [evidence: {f.evidence}]"
        lines.append(f"::{cmd} {','.join(props)}::{_escape_gh_data(body)}")
    return "\n".join(lines) + "\n"


def format_result(
    result: AuditResult,
    fmt: str,
    *,
    version: str = "0.1.0",
) -> str:
    """Dispatch audit result rendering to the requested format."""
    if fmt == "text":
        return format_text(result)
    if fmt == "json":
        return format_json(result)
    if fmt == "md":
        return format_markdown(result)
    if fmt == "sarif":
        return format_sarif(result, version=version)
    if fmt == "github":
        return format_github(result)
    raise ValueError(f"Unsupported output format: {fmt}")
