"""Unit tests for patch_gate.parser."""

from __future__ import annotations

import unittest

from patch_gate.parser import PatchLimitError, parse_patch, unquote_git_path


class TestParser(unittest.TestCase):
    def test_standard_git_diff_multi_file(self) -> None:
        patch = (
            "diff --git a/src/a.py b/src/a.py\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/a.py\n"
            "+++ b/src/a.py\n"
            "@@ -1,3 +1,4 @@ def foo():\n"
            " line1\n"
            "-line2\n"
            "+line2_new\n"
            "+line3_added\n"
            " line4\n"
            "diff --git a/src/b.py b/src/b.py\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/src/b.py\n"
            "@@ -0,0 +1,2 @@\n"
            "+hello\n"
            "+world\n"
        )
        parsed = parse_patch(patch)
        self.assertEqual(len(parsed.files), 2)
        self.assertEqual(parsed.files[0].effective_path, "src/a.py")
        self.assertEqual(parsed.files[0].added_lines, 2)
        self.assertEqual(parsed.files[0].removed_lines, 1)
        self.assertFalse(parsed.files[0].hunks[0].has_count_mismatch)
        self.assertEqual(parsed.files[1].effective_path, "src/b.py")
        self.assertTrue(parsed.files[1].is_new_file)
        self.assertEqual(parsed.total_added, 4)
        self.assertEqual(parsed.total_removed, 1)

    def test_standalone_unified_diff_without_git_header(self) -> None:
        patch = (
            "--- a/readme.txt\t2026-12-16 10:00:00 +0300\n"
            "+++ b/readme.txt\t2026-12-16 10:01:00 +0300\n"
            "@@ -1 +1 @@\n"
            "-old\n"
            "+new\n"
        )
        parsed = parse_patch(patch)
        self.assertEqual(len(parsed.files), 1)
        self.assertEqual(parsed.files[0].effective_path, "readme.txt")
        self.assertEqual(parsed.files[0].added_lines, 1)

    def test_unquote_git_path_octal_utf8_and_escapes(self) -> None:
        # "a/çğıöşü \"test\".txt"
        raw = '"a/\\303\\247\\304\\237\\304\\261\\303\\266\\305\\237\\303\\274 \\"test\\".txt"'
        decoded = unquote_git_path(raw)
        self.assertEqual(decoded, 'a/çğıöşü "test".txt')

    def test_paths_with_spaces_in_diff_git(self) -> None:
        patch = (
            "diff --git a/my folder/my file.py b/my folder/my file.py\n"
            "--- a/my folder/my file.py\n"
            "+++ b/my folder/my file.py\n"
            "@@ -1 +1 @@\n"
            "-x = 1\n"
            "+x = 2\n"
        )
        parsed = parse_patch(patch)
        self.assertEqual(parsed.files[0].git_old_path, "my folder/my file.py")
        self.assertEqual(parsed.files[0].git_new_path, "my folder/my file.py")

    def test_binary_patch_followed_by_text_file(self) -> None:
        patch = (
            "diff --git a/img.png b/img.png\n"
            "new file mode 100644\n"
            "GIT binary patch\n"
            "literal 4\n"
            "LcmZQzU|<0R00031\n"
            "\n"
            "diff --git a/after.py b/after.py\n"
            "--- a/after.py\n"
            "+++ b/after.py\n"
            "@@ -1 +1 @@\n"
            "-a\n"
            "+b\n"
        )
        parsed = parse_patch(patch)
        self.assertEqual(len(parsed.files), 2)
        self.assertTrue(parsed.files[0].is_binary)
        self.assertEqual(parsed.files[0].binary_kind, "git-binary-patch")
        self.assertEqual(parsed.files[1].effective_path, "after.py")
        self.assertFalse(parsed.files[1].is_binary)
        self.assertEqual(parsed.files[1].added_lines, 1)

    def test_crlf_and_no_newline_marker(self) -> None:
        patch = (
            "diff --git a/a.txt b/a.txt\r\n"
            "--- a/a.txt\r\n"
            "+++ b/a.txt\r\n"
            "@@ -1 +1 @@\r\n"
            "-old\r\n"
            "\\ No newline at end of file\r\n"
            "+new\r\n"
            "\\ No newline at end of file\r\n"
        )
        parsed = parse_patch(patch)
        self.assertEqual(len(parsed.files), 1)
        self.assertFalse(parsed.files[0].hunks[0].has_count_mismatch)

    def test_hunk_count_mismatch_and_orphan_hunk(self) -> None:
        patch = "@@ -1,3 +1,3 @@\n-only_one\n+only_one\n"
        parsed = parse_patch(patch)
        self.assertEqual(len(parsed.files), 1)
        self.assertTrue(parsed.files[0].parse_warnings)
        self.assertTrue(parsed.files[0].hunks[0].has_count_mismatch)

    def test_dos_limits_enforced(self) -> None:
        with self.assertRaises(PatchLimitError):
            parse_patch("x" * 500, max_bytes=100)
        with self.assertRaises(PatchLimitError):
            parse_patch("a\n" * 50, max_lines=10)


if __name__ == "__main__":
    unittest.main()
