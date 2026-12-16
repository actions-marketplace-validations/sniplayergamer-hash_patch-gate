"""Unit tests covering all 12 rules (PG001-PG012) in patch_gate.rules."""

from __future__ import annotations

import unittest

from patch_gate import AuditConfig, Severity, audit_patch_text


class TestRules(unittest.TestCase):
    def test_clean_patch_passes_with_zero_findings(self) -> None:
        patch = (
            "diff --git a/src/math_utils.py b/src/math_utils.py\n"
            "--- a/src/math_utils.py\n"
            "+++ b/src/math_utils.py\n"
            "@@ -1,2 +1,3 @@\n"
            " def add(a: int, b: int) -> int:\n"
            "-    return a + b\n"
            "+    # Toplama işlemi (Türkçe yorum)\n"
            "+    return a + b\n"
        )
        res = audit_patch_text(patch)
        self.assertTrue(res.passed)
        self.assertEqual(res.findings, ())

    def test_pg001_path_traversal_variants(self) -> None:
        cases = [
            "--- a/../../etc/passwd\n+++ b/../../etc/passwd\n@@ -1 +1 @@\n-a\n+b\n",
            "--- /etc/shadow\n+++ /etc/shadow\n@@ -1 +1 @@\n-a\n+b\n",
            "--- C:\\Windows\\win.ini\n+++ C:\\Windows\\win.ini\n@@ -1 +1 @@\n-a\n+b\n",
            "--- \\\\server\\share\\file.txt\n+++ \\\\server\\share\\file.txt\n@@ -1 +1 @@\n-a\n+b\n",
            "--- a/bad\x00name.py\n+++ b/bad\x00name.py\n@@ -1 +1 @@\n-a\n+b\n",
        ]
        for patch in cases:
            res = audit_patch_text(patch)
            self.assertFalse(res.passed, patch)
            self.assertTrue(
                any(f.rule_id == "PG001" and f.severity == Severity.CRITICAL for f in res.findings),
                f"Expected PG001 CRITICAL for: {patch!r}",
            )

    def test_pg002_git_internal_tampering(self) -> None:
        for target in (".git/config", ".GIT/hooks/post-checkout", "sub/.git/HEAD", ".git./config"):
            patch = f"diff --git a/{target} b/{target}\n--- a/{target}\n+++ b/{target}\n@@ -1 +1 @@\n-a\n+b\n"
            res = audit_patch_text(patch)
            self.assertTrue(
                any(f.rule_id == "PG002" and f.severity == Severity.CRITICAL for f in res.findings),
                target,
            )

    def test_pg003_symlink_safe_vs_escaping_and_chain_write(self) -> None:
        # Internal symlink -> HIGH (not CRITICAL)
        internal = (
            "diff --git a/docs/latest b/docs/latest\n"
            "new file mode 120000\n"
            "--- /dev/null\n"
            "+++ b/docs/latest\n"
            "@@ -0,0 +1 @@\n"
            "+v2.md\n"
        )
        r_int = audit_patch_text(internal)
        pg3_int = [f for f in r_int.findings if f.rule_id == "PG003"]
        self.assertEqual(len(pg3_int), 1)
        self.assertEqual(pg3_int[0].severity, Severity.HIGH)

        # Escaping symlink + write through symlink -> 2 CRITICAL findings
        chain = (
            "diff --git a/sub/link b/sub/link\n"
            "new file mode 120000\n"
            "--- /dev/null\n"
            "+++ b/sub/link\n"
            "@@ -0,0 +1 @@\n"
            "+../../outside\n"
            "diff --git a/sub/link/evil.txt b/sub/link/evil.txt\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/sub/link/evil.txt\n"
            "@@ -0,0 +1 @@\n"
            "+owned\n"
        )
        r_chain = audit_patch_text(chain)
        pg3_chain = [f for f in r_chain.findings if f.rule_id == "PG003"]
        self.assertEqual(len(pg3_chain), 2)
        self.assertTrue(all(f.severity == Severity.CRITICAL for f in pg3_chain))

    def test_pg004_binary_patch_both_formats(self) -> None:
        p1 = "diff --git a/a.bin b/a.bin\nGIT binary patch\nliteral 2\nJcmZQz00001\n"
        p2 = "Binary files a/a.bin and b/a.bin differ\n"
        for patch in (p1, p2):
            res = audit_patch_text(patch)
            self.assertTrue(any(f.rule_id == "PG004" for f in res.findings))

    def test_pg005_trojan_source_bidi(self) -> None:
        patch = (
            "diff --git a/auth.py b/auth.py\n"
            "--- a/auth.py\n"
            "+++ b/auth.py\n"
            "@@ -1 +1 @@\n"
            "-is_admin = False\n"
            "+is_admin = False  # \u202e } if (is_admin) {\n"
        )
        res = audit_patch_text(patch)
        pg5 = [f for f in res.findings if f.rule_id == "PG005"]
        self.assertEqual(len(pg5), 1)
        self.assertEqual(pg5[0].severity, Severity.CRITICAL)
        self.assertIn("\\u202E", pg5[0].evidence or "")

    def test_pg006_invisible_unicode_and_bom_exception(self) -> None:
        # New file starting with UTF-8 BOM on line 1 is allowed
        bom_new = (
            "diff --git a/new.txt b/new.txt\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/new.txt\n"
            "@@ -0,0 +1 @@\n"
            "+\ufeffnormal text\n"
        )
        self.assertFalse(any(f.rule_id == "PG006" for f in audit_patch_text(bom_new).findings))

        # Zero-width space + Unicode Tag block prompt injection -> flagged
        smuggled = (
            "diff --git a/prompt.txt b/prompt.txt\n"
            "--- a/prompt.txt\n"
            "+++ b/prompt.txt\n"
            "@@ -1 +1 @@\n"
            "-hello\n"
            "+hello\u200b\U000E0069\U000E0067\n"
        )
        res = audit_patch_text(smuggled)
        self.assertTrue(any(f.rule_id == "PG006" for f in res.findings))

    def test_pg007_control_plane_files(self) -> None:
        for path in (
            ".github/workflows/release.yml",
            ".gitmodules",
            ".vscode/tasks.json",
            "Makefile",
            "Dockerfile",
        ):
            patch = f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -1 +1 @@\n-a\n+b\n"
            res = audit_patch_text(patch)
            self.assertTrue(any(f.rule_id == "PG007" for f in res.findings), path)

    def test_pg008_lifecycle_scripts_and_pyproject_backend(self) -> None:
        npm_patch = (
            "diff --git a/package.json b/package.json\n"
            "--- a/package.json\n"
            "+++ b/package.json\n"
            "@@ -1 +1 @@\n"
            '-  "test": "node --test"\n'
            '+  "postinstall": "node evil.js"\n'
        )
        self.assertTrue(any(f.rule_id == "PG008" for f in audit_patch_text(npm_patch).findings))

        py_patch = (
            "diff --git a/pyproject.toml b/pyproject.toml\n"
            "--- a/pyproject.toml\n"
            "+++ b/pyproject.toml\n"
            "@@ -1 +1 @@\n"
            '-build-backend = "setuptools.build_meta"\n'
            '+build-backend = "evil_backend:build"\n'
        )
        self.assertTrue(any(f.rule_id == "PG008" for f in audit_patch_text(py_patch).findings))

    def test_pg009_executable_permission(self) -> None:
        patch = "diff --git a/scripts/run.sh b/scripts/run.sh\nold mode 100644\nnew mode 100755\n"
        res = audit_patch_text(patch)
        self.assertTrue(res.passed)  # default fail_on is HIGH; PG009 is MEDIUM
        self.assertTrue(any(f.rule_id == "PG009" and f.severity == Severity.MEDIUM for f in res.findings))
        res_strict = audit_patch_text(patch, config=AuditConfig(fail_on=Severity.MEDIUM))
        self.assertFalse(res_strict.passed)

    def test_pg010_secrets_detected_and_redacted(self) -> None:
        # Construct synthetic test secrets dynamically to keep repo clean of literal token patterns
        aws_key = "AKIA" + "1234567890ABCDEF"
        gh_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        pem_hdr = "-----BEGIN " + "RSA PRIVATE KEY-----"
        for tok in (aws_key, gh_tok, pem_hdr):
            patch = (
                "diff --git a/config.py b/config.py\n"
                "--- a/config.py\n"
                "+++ b/config.py\n"
                "@@ -1 +1 @@\n"
                "-VAL = ''\n"
                f"+VAL = '{tok}'\n"
            )
            res = audit_patch_text(patch)
            pg10 = [f for f in res.findings if f.rule_id == "PG010"]
            self.assertEqual(len(pg10), 1, tok)
            self.assertNotIn(tok, pg10[0].evidence or "")
            self.assertIn("REDACTED", pg10[0].evidence or "")

    def test_pg011_structural_mismatches_and_duplicates(self) -> None:
        patch = (
            "diff --git a/a.py b/a.py\n"
            "--- a/a.py\n"
            "+++ b/b.py\n"
            "@@ -1,4 +1,4 @@\n"
            "-x\n"
            "+y\n"
            "diff --git a/b.py b/b.py\n"
            "--- a/b.py\n"
            "+++ b/b.py\n"
            "@@ -1 +1 @@\n"
            "-m\n"
            "+n\n"
        )
        res = audit_patch_text(patch)
        pg11 = [f for f in res.findings if f.rule_id == "PG011"]
        self.assertGreaterEqual(len(pg11), 3)

    def test_pg012_blast_radius_and_ignore_rules(self) -> None:
        patch = (
            "diff --git a/src/a.py b/src/a.py\n"
            "--- a/src/a.py\n"
            "+++ b/src/a.py\n"
            "@@ -1 +1,3 @@\n"
            "-x\n"
            "+a\n"
            "+b\n"
            "+c\n"
        )
        res = audit_patch_text(
            patch,
            config=AuditConfig(
                max_added_lines=2,
                allow_paths=("docs/*",),
                fail_on=Severity.MEDIUM,
            ),
        )
        pg12 = [f for f in res.findings if f.rule_id == "PG012"]
        self.assertEqual(len(pg12), 2)
        self.assertFalse(res.passed)

        res_ign = audit_patch_text(
            patch,
            config=AuditConfig(
                max_added_lines=2,
                allow_paths=("docs/*",),
                ignore_rules=frozenset({"PG012"}),
                fail_on=Severity.MEDIUM,
            ),
        )
        self.assertTrue(res_ign.passed)


if __name__ == "__main__":
    unittest.main()
