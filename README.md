# patch-gate

**Zero-dependency pre-apply security and integrity auditor for unified `.patch` and `.diff` files.**

`patch-gate` parses and audits untrusted patches—from external contributors, mailing lists, or AI coding agents—**before** you run `git apply` or `patch`, without writing a single byte to disk, executing external processes, or making network calls.

---

## Why patch-gate?

`git apply --check` verifies whether a patch cleanly applies to your working tree, not whether it is safe to apply. Malicious or hallucinated patches can exploit symlink chains ([CVE-2023-23946](https://www.sentinelone.com/vulnerability-database/cve-2023-23946/)), smuggle Trojan Source BiDi overrides or invisible Unicode tag characters, silently tamper with `.github/workflows/` or `package.json` `postinstall` hooks, hide unreviewable `GIT binary patch` payloads, or leak credentials.

`patch-gate` runs 12 deterministic security and structural integrity rules (`PG001`–`PG012`) using only the Python 3.10+ standard library and outputs terminal-safe text, JSON, Markdown, **SARIF 2.1.0**, or GitHub Actions annotations.

---

## Install

Requires **Python 3.10+** (zero third-party runtime dependencies).

```bash
pip install git+https://github.com/sniplayergamer-hash/patch-gate.git
```

Or run directly from a cloned checkout without installing:

```bash
git clone https://github.com/sniplayergamer-hash/patch-gate.git
cd patch-gate
PYTHONPATH=src python3 -m patch_gate --version
```

---

## Quick Start

### Audit a `.patch` file or `stdin` before `git apply`

```bash
# Audit a patch file
patch-gate audit contributor.patch

# Pipe directly from git diff or an AI coding agent
git diff main | patch-gate audit -

# Enforce a strict blast-radius policy (only allow src/* changes)
patch-gate audit agent.patch --allow-path "src/*" --max-files 10 --fail-on medium
```

### Verified Example Output

Auditing a patch that creates an escaping symlink, writes through it (`CVE-2023-23946` pattern), and modifies a GitHub Actions workflow:

```text
patch-gate [FAIL] <stdin>
Files: 3 | +3/-1 lines | critical=2 high=1 medium=0 low=0 (fail-on=high)

[CRITICAL] PG003 Escaping symlink creation (mode 120000) — sub/link (patch line 1)
  Symlink 'sub/link' resolves outside repository root via '..' traversal.
  Evidence: sub/link -> ../../outside
[CRITICAL] PG003 Symlink-chain write detected (CVE-2023-23946 pattern) — sub/link/payload.txt (patch line 7)
  File 'sub/link/payload.txt' writes through symlink 'sub/link' declared in the same patch.
  Evidence: sub/link/payload.txt via sub/link
[HIGH] PG007 CI, build hook, or control-plane modification — .github/workflows/ci.yml (patch line 13)
  Patch modifies sensitive CI/build/control-plane file '.github/workflows/ci.yml'.
  Evidence: .github/workflows/ci.yml
```

Exit codes: `0` (passed), `1` (finding at or above `--fail-on`), `2` (usage, I/O, or DoS limit error).

---

## Built-in Rules (`PG001`–`PG012`)

Run `patch-gate rules` to list all rules from the CLI.

| Rule | Default Severity | What It Catches |
| --- | --- | --- |
| `PG001` | CRITICAL | Path traversal (`..`), absolute POSIX paths, Windows drive/UNC paths, NUL bytes, and ASCII control chars |
| `PG002` | CRITICAL | Direct writes to `.git/` internal metadata (`.git/config`, `.git/hooks`, case/trailing-dot variants) |
| `PG003` | CRITICAL / HIGH | Symlink creation (`mode 120000`), multi-hop escaping symlink chains, and `CVE-2023-23946` symlink-chain writes |
| `PG004` | HIGH | Opaque binary payloads (`GIT binary patch` and `Binary files ... differ`) |
| `PG005` | CRITICAL | Trojan Source Unicode BiDi override/isolate control characters in added lines or file paths |
| `PG006` | HIGH | Invisible zero-width characters and Unicode Tag block (`U+E0000`–`U+E007F`) smuggling |
| `PG007` | HIGH | Modifications to CI workflows, `.gitmodules`, `.gitattributes`, git hooks, `Makefile`, IDE tasks, `setup.py`, `Dockerfile` |
| `PG008` | HIGH | Added npm lifecycle scripts (`preinstall`/`postinstall`/`prepare` etc.) in `package.json`, `build-backend` in `pyproject.toml`, or `cmdclass` in `setup.cfg` |
| `PG009` | MEDIUM / HIGH | Executable permission bits (`100755`, `100700`, etc.) and privileged setuid/setgid mode bits (`HIGH`) |
| `PG010` | HIGH | High-confidence secrets and PEM private key headers in added lines (automatically `***REDACTED***` in reports) |
| `PG011` | HIGH | Structural tampering: `diff --git` vs `---`/`+++` path mismatch, hunk line-count mismatch, orphan hunks, duplicate file sections |
| `PG012` | MEDIUM | Blast-radius budgets (`--max-files`, `--max-added-lines`, `--max-deleted-files`) and `--allow-path` glob policy |

---

## Output Formats & GitHub Action

Supported `--format` values: `text` (default, terminal-sanitized against ANSI/CR spoofing), `json`, `md` (PR-comment Markdown table), `sarif` (SARIF 2.1.0 for GitHub Code Scanning), and `github` (workflow annotations).

### Use as a GitHub Action

```yaml
- name: Audit incoming patch
  uses: sniplayergamer-hash/patch-gate@main
  with:
    patch-file: incoming.patch
    format: sarif
    fail-on: high
    output-file: patch-gate.sarif
```

### Use as a Python Library

```python
from patch_gate import AuditConfig, Severity, audit_patch_text

result = audit_patch_text(patch_str, config=AuditConfig(fail_on=Severity.HIGH))
if not result.passed:
    for finding in result.findings:
        print(finding.rule_id, finding.severity.value, finding.file_path, finding.message)
```

---

## Honest Comparison

| Tool | Primary Purpose | Pre-Apply Security Gate | Zero Dependencies | SARIF 2.1.0 |
| --- | --- | --- | --- | --- |
| **`patch-gate`** | Pre-apply `.patch`/`.diff` security & integrity gate | Yes (12 rules, `PG001`–`PG012`) | Yes (Python 3.10+ stdlib) | Yes |
| **`git apply --check`** | Verifies patch applies cleanly to working tree | No (applyability only) | Built into Git | No |
| **Unified-diff appliers** (e.g. `mpatch`, `patchling-py` on [GitHub unified-diff](https://github.com/topics/unified-diff)) | Fuzzy/resilient application of AI-generated diffs | No | Varies | No |
| **[action-python-security-auditing](https://github.com/developmentseed/action-python-security-auditing)** | Full-repo Python SAST (`bandit`) + `pip-audit` | No (scans checked-out Python repos, not raw patches) | No | PR comment / artifact |

---

## When to Use / When NOT to Use

**Use `patch-gate` when:**
- You apply `.patch`/`.diff` files from external contributors, bug reports, or automated AI coding agents.
- You want a fast, deterministic, offline CI or local pre-apply gate with SARIF 2.1.0 and blast-radius limits (`--allow-path`, `--max-files`).

**Do NOT use `patch-gate` as a replacement for:**
- **Full semantic SAST or dependency scanning:** `patch-gate` inspects unified diff structure, paths, modes, Unicode, control-plane files, and high-confidence secret patterns—it does not perform AST data-flow analysis or CVE scanning on dependencies.
- **Disk-state symlink inspection:** `patch-gate` never touches the target repository on disk, so it detects symlinks declared *within the patch* (including multi-hop symlink chains) but does not inspect pre-existing symlinks already checked into your working tree.
- **Patch application:** `patch-gate` only audits patches; pair it with `git apply --check` and `git apply` after it exits `0`.

---

## Running Tests

```bash
PYTHONPATH=src python3 -W error -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
