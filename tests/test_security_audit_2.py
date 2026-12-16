"""Adversarial security regression tests (Audit 2: ANSI/MD/GitHub/SARIF injection, ReDoS, invalid UTF-8)."""

from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path

from patch_gate import audit_patch_file, audit_patch_text, format_result


class TestSecurityAudit2(unittest.TestCase):
    def test_terminal_ansi_and_cr_spoofing_neutralized(self) -> None:
        # Malicious filename attempting ANSI escape & carriage-return line overwrite
        patch = (
            "--- a/foo\x1b[31m\rPASS.py\n"
            "+++ b/foo\x1b[31m\rPASS.py\n"
            "@@ -1 +1 @@\n"
            "-a\n"
            "+b\n"
        )
        res = audit_patch_text(patch)
        self.assertFalse(res.passed)
        txt = format_result(res, "text")
        self.assertNotIn("\x1b", txt)
        self.assertNotIn("\r", txt)
        self.assertIn("\\x1b", txt)

    def test_markdown_backtick_and_html_breakout_neutralized(self) -> None:
        patch = (
            "diff --git a/.github/workflows/`<script>alert(1)</script>`.yml "
            "b/.github/workflows/`<script>alert(1)</script>`.yml\n"
            "--- a/.github/workflows/`<script>alert(1)</script>`.yml\n"
            "+++ b/.github/workflows/`<script>alert(1)</script>`.yml\n"
            "@@ -1 +1 @@\n"
            "-x\n"
            "+y\n"
        )
        res = audit_patch_text(patch)
        md = format_result(res, "md")
        self.assertNotIn("<script>", md)
        self.assertIn("&lt;script&gt;", md)
        self.assertIn("\\`", md)

    def test_github_workflow_command_injection_escaped(self) -> None:
        # Filename trying to inject a second GitHub Actions command via newline/colon/comma
        patch = (
            "--- a/bad,col:val%0A::error::forged.py\n"
            "+++ b/bad,col:val%0A::error::forged.py\n"
            "@@ -1 +1 @@\n"
            "-a\n"
            "+b # \u202e\n"
        )
        res = audit_patch_text(patch)
        gh = format_result(res, "github")
        # Each line must start with ::error and contain no raw BiDi or unescaped %0A injection
        for line in gh.strip().splitlines():
            self.assertTrue(line.startswith("::error "), line)
            self.assertNotIn("\u202e", line)
        self.assertIn("%2C", gh)
        self.assertIn("%3A", gh)
        self.assertIn("%250A", gh)

    def test_sarif_uri_percent_encodes_control_and_spaces(self) -> None:
        patch = (
            "--- a/dir with space/bad\x00file.py\n"
            "+++ b/dir with space/bad\x00file.py\n"
            "@@ -1 +1 @@\n"
            "-a\n"
            "+b\n"
        )
        res = audit_patch_text(patch)
        sarif = json.loads(format_result(res, "sarif"))
        uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertNotIn("\x00", uri)
        self.assertNotIn(" ", uri)
        self.assertIn("%00", uri)
        self.assertIn("%20", uri)

    def test_redos_linear_time_under_100kb_adversarial_lines(self) -> None:
        # Stress all regexes (secret patterns, npm lifecycle, hunk header) with long pathological strings
        long_prefix = "-----BEGIN " + ("A" * 50_000) + " " + ("xoxb-" + "a" * 50_000)
        patch = (
            "diff --git a/package.json b/package.json\n"
            "--- a/package.json\n"
            "+++ b/package.json\n"
            "@@ -1 +1 @@\n"
            "-{}\n"
            f"+{long_prefix}\n"
        )
        t0 = time.monotonic()
        res = audit_patch_text(patch)
        elapsed = time.monotonic() - t0
        self.assertIsNotNone(res.summary)
        self.assertLess(elapsed, 0.5, f"Potential ReDoS detected: took {elapsed:.2f}s")

    def test_invalid_utf8_bytes_handled_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "raw.patch"
            p.write_bytes(
                b"diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-old\n+bad\xff\xfe\xfd\n"
            )
            res = audit_patch_file(p)
            self.assertTrue(res.passed)
            self.assertEqual(res.summary.files_touched, 1)


    def test_allow_path_normalizes_windows_and_dotslash_globs(self) -> None:
        from patch_gate import AuditConfig, Severity

        patch = (
            "diff --git a/src/app.py b/src/app.py\n"
            "--- a/src/app.py\n"
            "+++ b/src/app.py\n"
            "@@ -1 +1 @@\n"
            "-a\n"
            "+b\n"
        )
        res = audit_patch_text(
            patch,
            config=AuditConfig(allow_paths=("./src\\*",), fail_on=Severity.MEDIUM),
        )
        self.assertTrue(res.passed, res.findings)


if __name__ == "__main__":
    unittest.main()
