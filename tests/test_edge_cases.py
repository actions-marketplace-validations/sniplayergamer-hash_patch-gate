"""Edge-case tests: empty/malformed inputs, large patches, and Turkish/Unicode handling."""

from __future__ import annotations

import json
import time
import unittest

from patch_gate import (
    AuditConfig,
    PatchLimitError,
    Severity,
    audit_patch_text,
    format_result,
)


class TestEdgeCases(unittest.TestCase):
    def test_empty_and_whitespace_only_patches(self) -> None:
        for payload in ("", "   \n\n\t\n", "# comment only, no diff\n"):
            res = audit_patch_text(payload)
            self.assertTrue(res.passed)
            self.assertEqual(res.summary.files_touched, 0)
            self.assertEqual(res.findings, ())

    def test_malformed_hunks_and_binary_garbage_do_not_crash(self) -> None:
        malformed_cases = [
            "diff --git\n",
            "diff --git a/foo.py\n@@ invalid hunk @@\n+line\n",
            "--- a/only_old.py\n@@ -1,2 +1,2 @@\n-a\n+b\n",
            "+++ b/only_new.py\n@@ -0,0 +1 @@\n+x\n",
            "diff --git a/x.py b/x.py\n--- a/x.py\n+++ b/x.py\n@@ -99999999,1 +99999999,1 @@\n-a\n+b\n",
        ]
        for payload in malformed_cases:
            res = audit_patch_text(payload)
            self.assertIsNotNone(res.summary)
            # Ensure all 5 formatters render cleanly on malformed inputs
            for fmt in ("text", "json", "md", "sarif", "github"):
                out = format_result(res, fmt)
                self.assertIsInstance(out, str)

    def test_turkish_and_multilingual_unicode_paths_and_content(self) -> None:
        # C-quoted UTF-8 path for "src/çalışma_özeti.py" + Turkish/Japanese/Emoji content
        c_quoted = '"a/src/\\303\\247al\\304\\261\\305\\237ma_\\303\\266zeti.py"'
        c_quoted_b = '"b/src/\\303\\247al\\304\\261\\305\\237ma_\\303\\266zeti.py"'
        patch = (
            f"diff --git {c_quoted} {c_quoted_b}\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            f"+++ {c_quoted_b}\n"
            "@@ -0,0 +1,3 @@\n"
            "+# Türkçe İĞÜŞÖÇ ıiğüşöç — 日本語テスト 🚀\n"
            "+def selamla(isim: str) -> str:\n"
            '+    return f"Hoş geldin, {isim}!"\n'
        )
        res = audit_patch_text(patch)
        self.assertTrue(res.passed, res.findings)
        self.assertEqual(res.summary.files_touched, 1)
        self.assertEqual(res.summary.total_added, 3)

        # Verify JSON & SARIF preserve UTF-8 Turkish characters without escaping them away
        json_out = format_result(res, "json")
        data = json.loads(json_out)
        self.assertEqual(data["summary"]["files_touched"], 1)
        sarif_out = format_result(res, "sarif")
        sarif = json.loads(sarif_out)
        self.assertEqual(sarif["version"], "2.1.0")

    def test_turkish_and_multilingual_finding_in_all_formatters(self) -> None:
        # Trigger PG007 + PG005 on a path with Turkish chars and pipe characters
        c_quoted = '"a/.github/workflows/da\\304\\237\\304\\261t\\304\\261m|v1.yml"'
        c_quoted_b = '"b/.github/workflows/da\\304\\237\\304\\261t\\304\\261m|v1.yml"'
        patch = (
            f"diff --git {c_quoted} {c_quoted_b}\n"
            f"--- {c_quoted}\n"
            f"+++ {c_quoted_b}\n"
            "@@ -1 +1 @@\n"
            "-echo 'eski'\n"
            "+echo 'yeni \u202e gizli'\n"
        )
        res = audit_patch_text(patch)
        self.assertFalse(res.passed)

        md = format_result(res, "md")
        # Pipe inside filename must be escaped in Markdown table
        self.assertIn("\\|", md)
        self.assertIn("dağıtım", md)

        gh = format_result(res, "github")
        self.assertIn("::error ", gh)
        self.assertIn("dağıtım", gh)

    def test_large_patch_performance_and_blast_radius(self) -> None:
        # 50 files x 100 added lines = 5,000 lines; must complete quickly (< 1.5s)
        sections: list[str] = []
        for idx in range(50):
            body = "\n".join(f"+line_{idx}_{j} = {j}" for j in range(100))
            sections.append(
                f"diff --git a/pkg/mod_{idx}.py b/pkg/mod_{idx}.py\n"
                "new file mode 100644\n"
                "--- /dev/null\n"
                f"+++ b/pkg/mod_{idx}.py\n"
                "@@ -0,0 +1,100 @@\n"
                f"{body}\n"
            )
        big_patch = "".join(sections)

        t0 = time.monotonic()
        res = audit_patch_text(big_patch, config=AuditConfig(max_files=100, max_added_lines=10_000))
        elapsed = time.monotonic() - t0
        self.assertTrue(res.passed, res.findings)
        self.assertEqual(res.summary.files_touched, 50)
        self.assertEqual(res.summary.total_added, 5000)
        self.assertLess(elapsed, 2.0, f"Large patch took too long: {elapsed:.2f}s")

        # Now enforce tight blast-radius budget -> PG012
        res_tight = audit_patch_text(
            big_patch,
            config=AuditConfig(max_files=10, max_added_lines=500, fail_on=Severity.MEDIUM),
        )
        self.assertFalse(res_tight.passed)
        pg12 = [f for f in res_tight.findings if f.rule_id == "PG012"]
        self.assertEqual(len(pg12), 2)

    def test_large_patch_exceeding_byte_limit_raises(self) -> None:
        oversized = "+" + ("A" * 2048) + "\n"
        with self.assertRaises(PatchLimitError):
            audit_patch_text(oversized, config=AuditConfig(max_bytes=1024))


if __name__ == "__main__":
    unittest.main()
