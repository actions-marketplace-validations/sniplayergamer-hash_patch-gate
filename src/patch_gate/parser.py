"""Safe, zero-dependency unified & Git diff parser with DoS guards."""

from __future__ import annotations

import re
from typing import Iterable

from .models import FilePatch, Hunk, ParsedPatch, PatchLine


class PatchLimitError(ValueError):
    """Raised when a patch exceeds configured byte or line safety limits."""


_HUNK_HEADER_RE = re.compile(
    r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@(.*)$"
)
_BINARY_DIFFER_RE = re.compile(
    r"^Binary files (.+) and (.+) differ$"
)

# C-style escape map used by git when quoting paths with special/non-ASCII chars
_C_ESCAPES: dict[str, str] = {
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    '"': '"',
}


def unquote_git_path(raw: str) -> str:
    """Decode a git C-quoted path (\"...\") into a UTF-8 string, or return raw."""
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        inner = raw[1:-1]
        out = bytearray()
        i = 0
        n = len(inner)
        while i < n:
            ch = inner[i]
            if ch == "\\" and i + 1 < n:
                nxt = inner[i + 1]
                if nxt in "01234567":
                    # Up to 3 octal digits representing a raw UTF-8 byte
                    oct_digits = nxt
                    j = i + 2
                    while j < n and len(oct_digits) < 3 and inner[j] in "01234567":
                        oct_digits += inner[j]
                        j += 1
                    val = int(oct_digits, 8)
                    if val <= 0xFF:
                        out.append(val)
                    else:
                        out.extend(oct_digits.encode("utf-8"))
                    i = j
                    continue
                if nxt in _C_ESCAPES:
                    out.extend(_C_ESCAPES[nxt].encode("utf-8"))
                    i += 2
                    continue
                out.extend(nxt.encode("utf-8"))
                i += 2
                continue
            out.extend(ch.encode("utf-8"))
            i += 1
        return out.decode("utf-8", errors="replace")
    return raw


def strip_diff_prefix(path: str, expected_prefix: str | None = None) -> str:
    """Strip standard a/ or b/ git diff prefix unless path is /dev/null."""
    if path == "/dev/null":
        return path
    if expected_prefix and path.startswith(expected_prefix):
        return path[len(expected_prefix):]
    if path.startswith(("a/", "b/", "i/", "w/", "c/", "o/")):
        return path[2:]
    return path


def _parse_header_path(rest: str, expected_prefix: str) -> str:
    """Parse path from '--- <path>[\\t<timestamp>]' or '+++ <path>[\\t<timestamp>]'."""
    # Preserve everything before the first tab (unified diff timestamp delimiter)
    token = rest.split("\t", 1)[0]
    if token.startswith('"'):
        # Find closing unescaped quote
        idx = 1
        while idx < len(token):
            if token[idx] == "\\" and idx + 1 < len(token):
                idx += 2
                continue
            if token[idx] == '"':
                token = token[: idx + 1]
                break
            idx += 1
        unquoted = unquote_git_path(token)
        return strip_diff_prefix(unquoted, expected_prefix)
    # Strip trailing spaces only if timestamp was separated by spaces? No: filenames
    # can contain spaces in git diffs (git uses \t only if timestamp exists).
    unquoted = token.rstrip("\r\n")
    return strip_diff_prefix(unquoted, expected_prefix)


def _split_git_diff_paths(rest: str) -> tuple[str | None, str | None]:
    """Parse 'diff --git <old> <new>' supporting quoted paths and spaces."""
    s = rest.strip("\r\n")
    if not s:
        return None, None

    # Case 1: first path is C-quoted
    if s.startswith('"'):
        idx = 1
        while idx < len(s):
            if s[idx] == "\\" and idx + 1 < len(s):
                idx += 2
                continue
            if s[idx] == '"':
                break
            idx += 1
        if idx >= len(s):
            return None, None
        first = s[: idx + 1]
        rem = s[idx + 1 :].lstrip(" ")
        if not rem:
            return strip_diff_prefix(unquote_git_path(first), "a/"), None
        second = rem
        return (
            strip_diff_prefix(unquote_git_path(first), "a/"),
            strip_diff_prefix(unquote_git_path(second), "b/"),
        )

    # Case 2: second path is C-quoted (e.g. a/foo "b/bar baz")
    quote_pos = s.find(' "')
    if quote_pos != -1 and s.endswith('"'):
        first = s[:quote_pos]
        second = s[quote_pos + 1 :]
        return (
            strip_diff_prefix(first, "a/"),
            strip_diff_prefix(unquote_git_path(second), "b/"),
        )

    # Case 3: unquoted paths; look for " b/" boundary (handles spaces in paths)
    marker = " b/"
    if s.startswith("a/") and marker in s:
        # If there is a unique or symmetric split, prefer exact match where old == new
        positions: list[int] = []
        start = 2
        while True:
            pos = s.find(marker, start)
            if pos == -1:
                break
            positions.append(pos)
            start = pos + 1
        for pos in positions:
            left = s[2:pos]
            right = s[pos + len(marker) :]
            if left == right:
                return left, right
        # Fallback to first " b/" split
        pos = positions[0]
        return s[2:pos], s[pos + len(marker) :]

    parts = s.split(" ", 1)
    if len(parts) == 2:
        return strip_diff_prefix(parts[0], "a/"), strip_diff_prefix(parts[1], "b/")
    return strip_diff_prefix(s, "a/"), None


def _looks_like_new_file_header(lines: list[str], idx: int) -> bool:
    """Check whether lines[idx] starts a standalone unified diff ('--- ' followed by '+++ ')."""
    if not lines[idx].startswith("--- "):
        return False
    return idx + 1 < len(lines) and lines[idx + 1].startswith("+++ ")


def parse_patch(
    text: str,
    *,
    max_bytes: int = 10 * 1024 * 1024,
    max_lines: int = 200_000,
) -> ParsedPatch:
    """Parse a unified or Git diff string into structured FilePatch objects.

    Enforces byte and line limits before deep processing to prevent DoS.
    Never modifies the filesystem or executes external processes.
    """
    if not isinstance(text, str):
        raise TypeError("Patch input must be a str")

    encoded_len = len(text.encode("utf-8", errors="replace"))
    if encoded_len > max_bytes:
        raise PatchLimitError(
            f"Patch size ({encoded_len} bytes) exceeds safety limit ({max_bytes} bytes)."
        )

    # Split strictly on CRLF/LF (never on bare CR or Unicode LS/PS to prevent parser differentials)
    normalized_eol = text.replace("\r\n", "\n")
    if normalized_eol == "":
        raw_lines = []
    else:
        raw_lines = normalized_eol.split("\n")
        if raw_lines and raw_lines[-1] == "":
            raw_lines.pop()
    total_lines = len(raw_lines)
    if total_lines > max_lines:
        raise PatchLimitError(
            f"Patch line count ({total_lines}) exceeds safety limit ({max_lines} lines)."
        )

    files: list[FilePatch] = []
    global_warnings: list[tuple[int, str]] = []
    current_file: FilePatch | None = None
    current_hunk: Hunk | None = None
    in_git_binary_payload = False
    old_cursor = 0
    new_cursor = 0

    def _start_file(line_no: int) -> FilePatch:
        nonlocal current_file, current_hunk, in_git_binary_payload
        fp = FilePatch(index=len(files), start_line=line_no)
        files.append(fp)
        current_file = fp
        current_hunk = None
        in_git_binary_payload = False
        return fp

    i = 0
    while i < total_lines:
        line = raw_lines[i]
        line_no = i + 1

        # 1. Start of a new Git diff section
        if line.startswith("diff --git "):
            fp = _start_file(line_no)
            fp.raw_headers.append((line_no, line))
            old_p, new_p = _split_git_diff_paths(line[len("diff --git ") :])
            fp.git_old_path = old_p
            fp.git_new_path = new_p
            if old_p is None or new_p is None:
                fp.parse_warnings.append(
                    (line_no, "Malformed 'diff --git' header could not be split cleanly.")
                )
            i += 1
            continue

        # 2. Skip opaque payload lines inside a GIT binary patch until next diff header
        if in_git_binary_payload:
            # A standalone unified diff header after binary payload also ends it
            if _looks_like_new_file_header(raw_lines, i):
                in_git_binary_payload = False
            else:
                i += 1
                continue

        # 3. Inside an active hunk: check if line belongs to the hunk or ends it
        if current_hunk is not None:
            # Check if a new hunk or standalone file header begins
            if line.startswith("@@ "):
                pass  # fall through to hunk header parser
            elif _looks_like_new_file_header(raw_lines, i) and (
                current_hunk.actual_old_count >= current_hunk.old_count
                and current_hunk.actual_new_count >= current_hunk.new_count
            ):
                current_hunk = None
                # fall through to start a new standalone file
            elif line.startswith("+"):
                current_hunk.lines.append(
                    PatchLine(
                        kind="+",
                        content=line[1:],
                        patch_line_no=line_no,
                        old_line_no=None,
                        new_line_no=new_cursor,
                    )
                )
                current_hunk.actual_new_count += 1
                new_cursor += 1
                i += 1
                continue
            elif line.startswith("-"):
                current_hunk.lines.append(
                    PatchLine(
                        kind="-",
                        content=line[1:],
                        patch_line_no=line_no,
                        old_line_no=old_cursor,
                        new_line_no=None,
                    )
                )
                current_hunk.actual_old_count += 1
                old_cursor += 1
                i += 1
                continue
            elif line.startswith(" "):
                current_hunk.lines.append(
                    PatchLine(
                        kind=" ",
                        content=line[1:],
                        patch_line_no=line_no,
                        old_line_no=old_cursor,
                        new_line_no=new_cursor,
                    )
                )
                current_hunk.actual_old_count += 1
                current_hunk.actual_new_count += 1
                old_cursor += 1
                new_cursor += 1
                i += 1
                continue
            elif line == "":
                # Some editors strip trailing space on empty context lines inside a hunk
                if (
                    current_hunk.actual_old_count < current_hunk.old_count
                    or current_hunk.actual_new_count < current_hunk.new_count
                ):
                    current_hunk.lines.append(
                        PatchLine(
                            kind=" ",
                            content="",
                            patch_line_no=line_no,
                            old_line_no=old_cursor,
                            new_line_no=new_cursor,
                        )
                    )
                    current_hunk.actual_old_count += 1
                    current_hunk.actual_new_count += 1
                    old_cursor += 1
                    new_cursor += 1
                    i += 1
                    continue
                else:
                    current_hunk = None
                    i += 1
                    continue
            elif line.startswith("\\ No newline at end of file"):
                current_hunk.lines.append(
                    PatchLine(
                        kind="\\",
                        content=line,
                        patch_line_no=line_no,
                        old_line_no=None,
                        new_line_no=None,
                    )
                )
                i += 1
                continue
            else:
                # Non-hunk metadata/trailing noise (e.g. git format-patch "-- \n2.45.0")
                current_hunk = None

        # 4. Hunk header
        if line.startswith("@@ "):
            m = _HUNK_HEADER_RE.match(line)
            if m:
                if current_file is None:
                    fp = _start_file(line_no)
                    fp.parse_warnings.append(
                        (line_no, "Orphan hunk header without preceding file header.")
                    )
                old_start = int(m.group(1))
                old_count = int(m.group(2)) if m.group(2) is not None else 1
                new_start = int(m.group(3))
                new_count = int(m.group(4)) if m.group(4) is not None else 1
                hunk = Hunk(
                    old_start=old_start,
                    old_count=old_count,
                    new_start=new_start,
                    new_count=new_count,
                    header=line,
                    patch_line_no=line_no,
                )
                current_file.hunks.append(hunk)
                current_hunk = hunk
                old_cursor = old_start
                new_cursor = new_start
                i += 1
                continue
            else:
                if current_file is not None:
                    current_file.parse_warnings.append(
                        (line_no, "Malformed hunk header.")
                    )
                else:
                    global_warnings.append((line_no, "Malformed hunk header."))
                i += 1
                continue

        # 5. Standalone unified diff header (--- / +++)
        if line.startswith("--- "):
            if current_file is None or current_file.old_path is not None or current_file.hunks:
                # Start a new FilePatch when not already in a git header waiting for ---
                if _looks_like_new_file_header(raw_lines, i):
                    _start_file(line_no)
                elif current_file is None:
                    i += 1
                    continue
            assert current_file is not None
            current_file.raw_headers.append((line_no, line))
            current_file.old_path = _parse_header_path(line[4:], "a/")
            if current_file.old_path == "/dev/null":
                current_file.is_new_file = True
            i += 1
            continue

        if line.startswith("+++ ") and current_file is not None:
            current_file.raw_headers.append((line_no, line))
            current_file.new_path = _parse_header_path(line[4:], "b/")
            if current_file.new_path == "/dev/null":
                current_file.is_deleted_file = True
            i += 1
            continue

        # 6. Git extended metadata headers
        if current_file is not None:
            if line.startswith("old mode "):
                current_file.raw_headers.append((line_no, line))
                current_file.old_mode = line[len("old mode ") :].strip()
            elif line.startswith("new mode "):
                current_file.raw_headers.append((line_no, line))
                current_file.new_mode = line[len("new mode ") :].strip()
            elif line.startswith("new file mode "):
                current_file.raw_headers.append((line_no, line))
                current_file.new_mode = line[len("new file mode ") :].strip()
                current_file.is_new_file = True
            elif line.startswith("deleted file mode "):
                current_file.raw_headers.append((line_no, line))
                current_file.old_mode = line[len("deleted file mode ") :].strip()
                current_file.is_deleted_file = True
            elif line.startswith("rename from "):
                current_file.raw_headers.append((line_no, line))
                current_file.rename_from = unquote_git_path(line[len("rename from ") :].strip())
            elif line.startswith("rename to "):
                current_file.raw_headers.append((line_no, line))
                current_file.rename_to = unquote_git_path(line[len("rename to ") :].strip())
            elif line.startswith("copy from "):
                current_file.raw_headers.append((line_no, line))
                current_file.copy_from = unquote_git_path(line[len("copy from ") :].strip())
            elif line.startswith("copy to "):
                current_file.raw_headers.append((line_no, line))
                current_file.copy_to = unquote_git_path(line[len("copy to ") :].strip())
            elif line == "GIT binary patch":
                current_file.raw_headers.append((line_no, line))
                current_file.is_binary = True
                current_file.binary_kind = "git-binary-patch"
                in_git_binary_payload = True
            else:
                bm = _BINARY_DIFFER_RE.match(line)
                if bm:
                    current_file.raw_headers.append((line_no, line))
                    current_file.is_binary = True
                    current_file.binary_kind = "binary-files-differ"
                    if current_file.old_path is None:
                        current_file.old_path = strip_diff_prefix(
                            unquote_git_path(bm.group(1)), "a/"
                        )
                    if current_file.new_path is None:
                        current_file.new_path = strip_diff_prefix(
                            unquote_git_path(bm.group(2)), "b/"
                        )
        else:
            # Binary files differ outside a 'diff --git' block
            bm = _BINARY_DIFFER_RE.match(line)
            if bm:
                fp = _start_file(line_no)
                fp.raw_headers.append((line_no, line))
                fp.is_binary = True
                fp.binary_kind = "binary-files-differ"
                fp.old_path = strip_diff_prefix(unquote_git_path(bm.group(1)), "a/")
                fp.new_path = strip_diff_prefix(unquote_git_path(bm.group(2)), "b/")

        i += 1

    return ParsedPatch(
        files=tuple(files),
        total_bytes=encoded_len,
        total_lines=total_lines,
        parse_warnings=tuple(global_warnings),
    )


def iter_all_declared_paths(fp: FilePatch) -> Iterable[tuple[str, str]]:
    """Yield (source_field, path) for every non-null path declared on a FilePatch."""
    fields = (
        ("git_old_path", fp.git_old_path),
        ("git_new_path", fp.git_new_path),
        ("old_path", fp.old_path),
        ("new_path", fp.new_path),
        ("rename_from", fp.rename_from),
        ("rename_to", fp.rename_to),
        ("copy_from", fp.copy_from),
        ("copy_to", fp.copy_to),
    )
    for label, value in fields:
        if value is not None and value != "/dev/null":
            yield label, value
