"""Adversarial security regression tests (Audit 1: path/symlink/mode/control-plane bypasses)."""

from __future__ import annotations

import unittest

from patch_gate import Severity, audit_patch_text


class TestSecurityAudit1(unittest.TestCase):
    def test_multi_hop_symlink_chain_escape_blocked(self) -> None:
        # GHSA-6jjj-57g2-ph6c / CVE-2023-23946 intermediate symlink bypass:
        # a/d -> . ; a/evil -> d/../.. (lexically 'a/d/../..' looks like '.', but resolves to '..'!)
        patch = (
            "diff --git a/a/d b/a/d\n"
            "new file mode 120000\n"
            "--- /dev/null\n"
            "+++ b/a/d\n"
            "@@ -0,0 +1 @@\n"
            "+.\n"
            "diff --git a/a/evil b/a/evil\n"
            "new file mode 120000\n"
            "--- /dev/null\n"
            "+++ b/a/evil\n"
            "@@ -0,0 +1 @@\n"
            "+d/../..\n"
        )
        res = audit_patch_text(patch)
        self.assertFalse(res.passed)
        crit = [f for f in res.findings if f.rule_id == "PG003" and f.severity == Severity.CRITICAL]
        self.assertEqual(len(crit), 1, res.findings)
        self.assertIn("a/evil", crit[0].file_path)

    def test_symlink_chain_write_with_dot_and_double_slash_and_case_bypass(self) -> None:
        patch = (
            "diff --git a/sub/link b/sub/link\n"
            "new file mode 120000\n"
            "--- /dev/null\n"
            "+++ b/sub/link\n"
            "@@ -0,0 +1 @@\n"
            "+inner\n"
            "diff --git a/sub/./LINK//payload.txt b/sub/./LINK//payload.txt\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/sub/./LINK//payload.txt\n"
            "@@ -0,0 +1 @@\n"
            "+pwn\n"
        )
        res = audit_patch_text(patch)
        self.assertFalse(res.passed)
        crit = [f for f in res.findings if f.rule_id == "PG003" and f.severity == Severity.CRITICAL]
        self.assertEqual(len(crit), 1, res.findings)

    def test_control_plane_dot_and_double_slash_bypass_blocked(self) -> None:
        for path in (
            ".github//workflows/ci.yml",
            ".github/./workflows/ci.yml",
            ".vscode//tasks.json",
            "./.devcontainer/./devcontainer.json",
        ):
            patch = f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-a\n+b\n"
            res = audit_patch_text(patch)
            self.assertTrue(
                any(f.rule_id == "PG007" for f in res.findings),
                f"Expected PG007 for obfuscated path {path}",
            )

    def test_duplicate_file_obfuscated_path_bypass_blocked(self) -> None:
        patch = (
            "diff --git a/src/app.py b/src/app.py\n"
            "--- a/src/app.py\n"
            "+++ b/src/app.py\n"
            "@@ -1 +1 @@\n"
            "-x = 1\n"
            "+x = 2\n"
            "diff --git a/src/./app.py b/src//app.py\n"
            "--- a/src/./app.py\n"
            "+++ b/src//app.py\n"
            "@@ -1 +1 @@\n"
            "-x = 2\n"
            "+x = 999\n"
        )
        res = audit_patch_text(patch)
        self.assertTrue(
            any(f.rule_id == "PG011" and "Duplicate" in f.title for f in res.findings),
            res.findings,
        )

    def test_nonstandard_exec_and_setuid_modes_blocked(self) -> None:
        p_exec = "diff --git a/tool.sh b/tool.sh\nnew file mode 100700\n"
        r_exec = audit_patch_text(p_exec)
        self.assertTrue(
            any(f.rule_id == "PG009" and f.severity == Severity.MEDIUM for f in r_exec.findings)
        )

        p_suid = "diff --git a/helper b/helper\nnew file mode 104755\n"
        r_suid = audit_patch_text(p_suid)
        self.assertFalse(r_suid.passed)
        self.assertTrue(
            any(f.rule_id == "PG009" and f.severity == Severity.HIGH for f in r_suid.findings)
        )

    def test_setup_cfg_cmdclass_hook_blocked(self) -> None:
        patch = (
            "diff --git a/setup.cfg b/setup.cfg\n"
            "--- a/setup.cfg\n"
            "+++ b/setup.cfg\n"
            "@@ -1 +1 @@\n"
            "-name = demo\n"
            "+cmdclass = evil.InstallHook\n"
        )
        res = audit_patch_text(patch)
        self.assertFalse(res.passed)
        self.assertTrue(any(f.rule_id == "PG008" for f in res.findings))


if __name__ == "__main__":
    unittest.main()
