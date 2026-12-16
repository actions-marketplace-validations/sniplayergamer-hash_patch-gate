"""End-to-end CLI tests (subprocess execution + real git diff pipeline)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"


def _run_cli(*args: str, stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONPATH": str(SRC_DIR)}
    return subprocess.run(
        [sys.executable, "-m", "patch_gate", *args],
        input=stdin_text,
        text=True,
        capture_output=True,
        env=env,
    )


class TestCliE2E(unittest.TestCase):
    def test_version_and_rules_subcommand(self) -> None:
        r_ver = _run_cli("--version")
        self.assertEqual(r_ver.returncode, 0)
        self.assertIn("patch-gate", r_ver.stdout)

        r_rules = _run_cli("rules")
        self.assertEqual(r_rules.returncode, 0)
        for num in range(1, 13):
            self.assertIn(f"PG{num:03d}", r_rules.stdout)

    def test_real_git_diff_clean_and_malicious(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
            subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=tmp_path, check=True)
            subprocess.run(["git", "config", "user.name", "Test"], cwd=tmp_path, check=True)

            target = tmp_path / "hello.py"
            target.write_text("print('hi')\n", encoding="utf-8")
            subprocess.run(["git", "add", "hello.py"], cwd=tmp_path, check=True)
            subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=tmp_path, check=True)

            # Clean modification
            target.write_text("print('merhaba dünya')\n", encoding="utf-8")
            diff_clean = subprocess.run(
                ["git", "diff"], cwd=tmp_path, text=True, capture_output=True, check=True
            ).stdout
            r_clean = _run_cli("audit", "-", stdin_text=diff_clean)
            self.assertEqual(r_clean.returncode, 0, r_clean.stdout + r_clean.stderr)
            self.assertIn("[PASS]", r_clean.stdout)

            # Malicious BiDi injection
            target.write_text("print('ok')  # \u202e hidden\n", encoding="utf-8")
            diff_bad = subprocess.run(
                ["git", "diff"], cwd=tmp_path, text=True, capture_output=True, check=True
            ).stdout
            r_bad = _run_cli("audit", "-", "--format", "sarif", stdin_text=diff_bad)
            self.assertEqual(r_bad.returncode, 1)
            sarif = json.loads(r_bad.stdout)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["runs"][0]["results"][0]["ruleId"], "PG005")

    def test_file_input_all_formats_and_output_flag(self) -> None:
        patch_text = (
            "diff --git a/.github/workflows/deploy.yml b/.github/workflows/deploy.yml\n"
            "--- a/.github/workflows/deploy.yml\n"
            "+++ b/.github/workflows/deploy.yml\n"
            "@@ -1 +1 @@\n"
            "-run: echo ok\n"
            "+run: echo changed\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            pfile = Path(tmp) / "change.patch"
            pfile.write_text(patch_text, encoding="utf-8")
            out_file = Path(tmp) / "report.json"

            r_out = _run_cli("audit", str(pfile), "--format", "json", "--output", str(out_file))
            self.assertEqual(r_out.returncode, 1)
            self.assertEqual(r_out.stdout, "")
            data = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertFalse(data["summary"]["passed"])
            self.assertEqual(data["findings"][0]["rule_id"], "PG007")

            r_md = _run_cli("audit", str(pfile), "--format", "md")
            self.assertEqual(r_md.returncode, 1)
            self.assertIn("| HIGH | PG007 |", r_md.stdout)

            r_gh = _run_cli("audit", str(pfile), "--format", "github")
            self.assertEqual(r_gh.returncode, 1)
            self.assertIn("::error file=.github/workflows/deploy.yml", r_gh.stdout)

    def test_quiet_and_error_exit_codes(self) -> None:
        clean = "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-1\n+2\n"
        r_q = _run_cli("audit", "-", "--quiet", stdin_text=clean)
        self.assertEqual(r_q.returncode, 0)
        self.assertEqual(r_q.stdout, "")

        # Missing file -> exit 2
        self.assertEqual(_run_cli("audit", "/nonexistent/path/x.patch").returncode, 2)
        # Directory instead of file -> exit 2
        self.assertEqual(_run_cli("audit", str(REPO_ROOT)).returncode, 2)
        # Unknown rule -> exit 2
        self.assertEqual(_run_cli("audit", "-", "--ignore-rule", "PG999", stdin_text=clean).returncode, 2)
        # Bounded stdin limit -> exit 2
        r_lim = _run_cli("audit", "-", "--max-bytes", "10", stdin_text=clean)
        self.assertEqual(r_lim.returncode, 2)
        self.assertIn("safety limit", r_lim.stderr)


if __name__ == "__main__":
    unittest.main()
