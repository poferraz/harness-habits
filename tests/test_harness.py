"""Black-box acceptance tests for tools/harness.py (Stage 02: plan & verify)."""

from __future__ import annotations

import datetime as dt
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HARNESS_PY = REPO_ROOT / "tools" / "harness.py"


def run_harness(
    *args: str, cwd: Path | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(HARNESS_PY), *args],
        cwd=str(cwd or REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )


def snapshot_tree(root: Path) -> dict[str, tuple[str, object, int]]:
    """Capture relative paths, types, content/link target, and mtime_ns."""
    entries: dict[str, tuple[str, object, int]] = {}
    for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur_path = Path(current)
        for dname in sorted(dirnames):
            p = cur_path / dname
            rel = p.relative_to(root).as_posix() + "/"
            st = p.lstat()
            if p.is_symlink():
                entries[rel] = ("symlink", os.readlink(p), st.st_mtime_ns)
            else:
                entries[rel] = ("dir", None, st.st_mtime_ns)
        for fname in sorted(filenames):
            p = cur_path / fname
            rel = p.relative_to(root).as_posix()
            st = p.lstat()
            if p.is_symlink():
                entries[rel] = ("symlink", os.readlink(p), st.st_mtime_ns)
            else:
                entries[rel] = ("file", p.read_bytes(), st.st_mtime_ns)
    return entries


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def create_valid_icm_repo(root: Path) -> None:
    """Create a minimal valid ICM repository that passes `harness.py verify`."""
    write_text(
        root / "AGENTS.md",
        "\n".join(
            [
                "# Sample Project",
                "",
                "Minimal valid ICM workspace.",
                "",
                "- [CONTEXT.md](CONTEXT.md)",
                "- [Threat Model](docs/THREAT-MODEL.md)",
                "- [Runbook](docs/RUNBOOK.md)",
                "- [Lessons](docs/LESSONS.md)",
                "- [Bootstrap](stages/00_bootstrap/CONTEXT.md)",
            ]
        )
        + "\n",
    )
    write_text(
        root / "CONTEXT.md",
        "\n".join(
            [
                "# CONTEXT - Sample Project",
                "",
                "| Stage | Status | Check |",
                "|---|---|---|",
                "| [00_bootstrap](stages/00_bootstrap/CONTEXT.md) | Active | Pending |",
            ]
        )
        + "\n",
    )
    write_text(root / "docs" / "THREAT-MODEL.md", "# Threat Model\n\nTop 3 risks.\n")
    write_text(root / "docs" / "RUNBOOK.md", "# Runbook\n\nBootstrap and rollback.\n")
    write_text(root / "docs" / "LESSONS.md", "# Lessons\n\nAppend-only log.\n")
    write_text(
        root / "stages" / "00_bootstrap" / "CONTEXT.md",
        "\n".join(
            [
                "# 00_bootstrap",
                "",
                "Reference: [Root Context](../../CONTEXT.md)",
            ]
        )
        + "\n",
    )
    write_text(
        root / "README.md",
        "\n".join(
            [
                "# Sample Project",
                "",
                "<picture>",
                '  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">',
                '  <img src="assets/banner-light.svg" alt="Sample Banner">',
                "</picture>",
                "",
                "See [docs](docs/RUNBOOK.md) and [external](https://example.com) and `#local`.",
                "",
                "```markdown",
                "[ignored-in-fence](docs/DOES_NOT_EXIST.md)",
                "```",
                "",
                "Inline code `[ignored-inline](docs/ALSO_MISSING.md)` is skipped.",
            ]
        )
        + "\n",
    )
    write_text(
        root / "assets" / "banner-light.svg",
        '<svg xmlns="http://www.w3.org/2000/svg"></svg>\n',
    )
    write_text(
        root / "assets" / "banner-dark.svg",
        '<svg xmlns="http://www.w3.org/2000/svg"></svg>\n',
    )


class TestPlanCommand(unittest.TestCase):
    def test_plan_empty_repo_reports_add_pointer_grill_and_stays_byte_identical(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "empty-repo"
            target.mkdir()
            before = snapshot_tree(target)

            res = run_harness("plan", str(target))
            self.assertEqual(res.returncode, 0, res.stderr or res.stdout)

            after = snapshot_tree(target)
            self.assertEqual(before, after, "plan must leave target byte-identical")

            out = res.stdout
            self.assertIn("ADD", out)
            self.assertIn("POINTER", out)
            self.assertIn("AGENTS.md", out)
            self.assertIn("CLAUDE.md", out)
            self.assertIn("GEMINI.md", out)
            self.assertIn("CONTEXT.md", out)
            self.assertIn(".gitignore", out)
            # Grill-Me numbered decision prompts
            self.assertRegex(out, r"(?i)grill|decision")
            self.assertIn("1.", out)

    def test_plan_nonexistent_target_exits_1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            res = run_harness("plan", str(missing))
            self.assertEqual(res.returncode, 1)

    def test_plan_messy_existing_repo_actions_and_byte_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "messy-repo"
            target.mkdir()
            write_text(target / "AGENTS.md", "# Custom existing rules\n")
            write_text(target / "CLAUDE.md", "@AGENTS.md\n")
            write_text(target / ".cursorrules", "legacy cursor rules\n")
            write_text(target / ".gitignore", "*.log\nnode_modules/\n")
            write_text(target / "CONTEXT.md", "# Old context\n")

            before = snapshot_tree(target)
            res = run_harness("plan", str(target), "--json")
            self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
            after = snapshot_tree(target)
            self.assertEqual(before, after, "plan --json must leave target byte-identical")

            payload = json.loads(res.stdout)
            self.assertFalse(payload["blocked_by_collision"])
            self.assertIn(".cursorrules", payload["detected_existing"])

            by_path = {item["path"]: item["action"] for item in payload["actions"]}
            self.assertEqual(by_path.get("AGENTS.md"), "ARCHIVE")
            self.assertEqual(by_path.get("CONTEXT.md"), "ARCHIVE")
            self.assertEqual(by_path.get(".gitignore"), "APPEND")
            self.assertEqual(by_path.get("CLAUDE.md"), "SKIP")
            self.assertEqual(by_path.get("GEMINI.md"), "POINTER")
            self.assertEqual(by_path.get("docs/THREAT-MODEL.md"), "ADD")

    def test_plan_gitignore_with_default_deny_is_skip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "repo"
            target.mkdir()
            write_text(
                target / ".gitignore",
                "*.pyc\n# --- harness-habits default-deny ---\n.env\n",
            )
            res = run_harness("plan", str(target), "--json")
            self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
            payload = json.loads(res.stdout)
            by_path = {item["path"]: item["action"] for item in payload["actions"]}
            self.assertEqual(by_path.get(".gitignore"), "SKIP")

    def test_plan_detects_incoming_case_folded_file_and_parent_dir_collisions(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "case-repo"
            target.mkdir()
            # Lowercase file colliding with incoming CONTEXT.md
            write_text(target / "context.md", "# lowercase context\n")
            # Capitalized parent dir colliding with incoming docs/*
            write_text(target / "Docs" / "notes.txt", "existing notes\n")

            before = snapshot_tree(target)
            res = run_harness("plan", str(target), "--json")
            self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
            after = snapshot_tree(target)
            self.assertEqual(before, after)

            payload = json.loads(res.stdout)
            self.assertTrue(payload["blocked_by_collision"])
            self.assertTrue(len(payload["collisions"]) >= 2)
            actions_by_path = {item["path"]: item["action"] for item in payload["actions"]}
            self.assertEqual(actions_by_path.get("CONTEXT.md"), "COLLISION")
            self.assertEqual(actions_by_path.get("docs/RUNBOOK.md"), "COLLISION")

    def test_plan_detects_intra_target_collision_when_filesystem_supports_it(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "intra-case"
            target.mkdir()
            write_text(target / "CONTEXT.md", "upper\n")
            write_text(target / "context.md", "lower\n")
            if sorted(os.listdir(target)) != ["CONTEXT.md", "context.md"]:
                self.skipTest("Filesystem is case-insensitive; cannot create dual entries")

            res = run_harness("plan", str(target), "--json")
            self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
            payload = json.loads(res.stdout)
            self.assertTrue(payload["blocked_by_collision"])
            self.assertTrue(payload["collisions"])

    def test_plan_detects_symlink_destination_and_file_blocking_parent_dir(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside.md"
            write_text(outside, "outside\n")

            target = base / "conflict-repo"
            target.mkdir()
            # Symlink at incoming destination AGENTS.md
            os.symlink(outside, target / "AGENTS.md")
            # Regular file blocking incoming docs/ directory
            write_text(target / "docs", "i am a file blocking docs/\n")

            before = snapshot_tree(target)
            res = run_harness("plan", str(target), "--json")
            self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
            after = snapshot_tree(target)
            self.assertEqual(before, after)

            payload = json.loads(res.stdout)
            self.assertTrue(payload["blocked_by_collision"])
            actions_by_path = {item["path"]: item["action"] for item in payload["actions"]}
            self.assertEqual(actions_by_path.get("AGENTS.md"), "COLLISION")
            self.assertEqual(actions_by_path.get("docs/RUNBOOK.md"), "COLLISION")

    def test_plan_invalid_pointers_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "repo"
            target.mkdir()
            res = run_harness("plan", str(target), "--pointers", "bogus")
            self.assertEqual(res.returncode, 2)

    def test_plan_json_structure_github_pack_and_pointer_variants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "pack-repo"
            target.mkdir()
            res = run_harness(
                "plan",
                str(target),
                "--project-name",
                "my-widget",
                "--github-pack",
                "--json",
            )
            self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
            payload = json.loads(res.stdout)

            expected_keys = {
                "target",
                "project_name",
                "detected_existing",
                "collisions",
                "blocked_by_collision",
                "actions",
                "grill_prompts",
            }
            self.assertTrue(expected_keys.issubset(payload.keys()))
            self.assertEqual(payload["project_name"], "my-widget")
            self.assertIsInstance(payload["detected_existing"], list)
            self.assertIsInstance(payload["collisions"], list)
            self.assertIsInstance(payload["blocked_by_collision"], bool)
            self.assertIsInstance(payload["actions"], list)
            self.assertIsInstance(payload["grill_prompts"], list)
            self.assertTrue(len(payload["grill_prompts"]) >= 1)

            for item in payload["actions"]:
                self.assertTrue({"action", "path", "source", "reason"}.issubset(item.keys()))
            for prompt in payload["grill_prompts"]:
                self.assertTrue({"number", "question", "default"}.issubset(prompt.keys()))

            paths = {item["path"] for item in payload["actions"]}
            for gp in (
                "SECURITY.md",
                ".github/PULL_REQUEST_TEMPLATE.md",
                ".github/dependabot.yml",
                ".github/workflows/scorecard.yml",
            ):
                self.assertIn(gp, paths)

            # --pointers none omits CLAUDE.md and GEMINI.md
            res_none = run_harness("plan", str(target), "--pointers", "none", "--json")
            self.assertEqual(res_none.returncode, 0, res_none.stderr or res_none.stdout)
            none_paths = {item["path"] for item in json.loads(res_none.stdout)["actions"]}
            self.assertNotIn("CLAUDE.md", none_paths)
            self.assertNotIn("GEMINI.md", none_paths)


class TestVerifyCommand(unittest.TestCase):
    def test_verify_valid_repo_passes_is_read_only_and_writes_check_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "valid-repo"
            create_valid_icm_repo(target)

            before = snapshot_tree(target)
            res = run_harness("verify", str(target))
            self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
            after = snapshot_tree(target)
            self.assertEqual(before, after, "verify without --check-out must be read-only")

            check_path = target / "stages" / "00_bootstrap" / "check.md"
            res_out = run_harness(
                "verify", str(target), "--check-out", str(check_path), "--json"
            )
            self.assertEqual(res_out.returncode, 0, res_out.stderr or res_out.stdout)
            self.assertTrue(check_path.is_file())
            check_text = check_path.read_text(encoding="utf-8")
            first_line = check_text.splitlines()[0]
            self.assertEqual(first_line, "pass")
            today_utc = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
            self.assertIn(today_utc, check_text)

    def test_verify_fails_when_agents_exceeds_max_lines(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "long-agents"
            create_valid_icm_repo(target)
            write_text(target / "AGENTS.md", "\n".join(f"line {i}" for i in range(61)) + "\n")

            res = run_harness("verify", str(target))
            self.assertEqual(res.returncode, 1)

            res_relaxed = run_harness("verify", str(target), "--max-agents-lines", "65")
            self.assertEqual(res_relaxed.returncode, 0, res_relaxed.stderr or res_relaxed.stdout)

    def test_verify_fails_on_missing_required_docs_or_stage(self) -> None:
        required = [
            "AGENTS.md",
            "CONTEXT.md",
            "docs/THREAT-MODEL.md",
            "docs/RUNBOOK.md",
            "docs/LESSONS.md",
            "stages/00_bootstrap/CONTEXT.md",
        ]
        for rel in required:
            with self.subTest(missing=rel), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "missing-doc"
                create_valid_icm_repo(target)
                (target / rel).unlink()
                res = run_harness("verify", str(target))
                self.assertEqual(res.returncode, 1, f"expected fail when {rel} is missing")

    def test_verify_fails_on_wrong_on_disk_casing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "bad-case"
            create_valid_icm_repo(target)
            # Two-step rename ensures APFS updates directory entry casing.
            (target / "CONTEXT.md").rename(target / "CONTEXT.tmp")
            (target / "CONTEXT.tmp").rename(target / "context.md")

            res = run_harness("verify", str(target))
            self.assertEqual(res.returncode, 1)

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "bad-dir-case"
            create_valid_icm_repo(target)
            (target / "docs").rename(target / "docs_tmp")
            (target / "docs_tmp").rename(target / "Docs")

            res = run_harness("verify", str(target))
            self.assertEqual(res.returncode, 1)

    def test_verify_fails_when_cold_start_tokens_reach_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "heavy-cold-start"
            create_valid_icm_repo(target)
            # >= 16,000 chars yields >= 4,000 estimated tokens
            write_text(
                target / "stages" / "00_bootstrap" / "CONTEXT.md",
                "# 00_bootstrap\n\n" + ("word " * 3300) + "\n",
            )

            res = run_harness("verify", str(target))
            self.assertEqual(res.returncode, 1)

            res_higher = run_harness("verify", str(target), "--max-tokens", "6000")
            self.assertEqual(res_higher.returncode, 0, res_higher.stderr or res_higher.stdout)

    def test_verify_checks_markdown_and_html_links_and_escapes(self) -> None:
        cases = [
            ("broken-md", "See [missing](docs/MISSING.md).\n"),
            ("escape-md", "See [outside](../outside.md).\n"),
            ("broken-img", '<img src="assets/missing.png" alt="x">\n'),
            (
                "broken-picture-srcset",
                "<picture>\n"
                '  <source media="(prefers-color-scheme: dark)" srcset="assets/missing-dark.svg 1x">\n'
                '  <img src="assets/banner-light.svg" alt="ok">\n'
                "</picture>\n",
            ),
            ("escape-img", '<img src="../outside.svg" alt="x">\n'),
        ]
        for label, snippet in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                write_text(base / "outside.md", "outside\n")
                write_text(base / "outside.svg", "<svg></svg>\n")
                target = base / "repo"
                create_valid_icm_repo(target)
                write_text(target / "docs" / "RUNBOOK.md", "# Runbook\n\n" + snippet)

                res = run_harness("verify", str(target))
                self.assertEqual(res.returncode, 1, f"expected fail for {label}")

    def test_verify_fails_on_hygiene_violations(self) -> None:
        macos_path = "/" + "Users/alice/secret"
        linux_path = "/" + "home/alice/secret"
        file_uri = "file:" + "///tmp/secret.txt"
        priv_key = "-----BEGIN RSA " + "PRIVATE " + "KEY" + "-----"
        jinja_var = "{" + "{ project_name }" + "}"
        jinja_tag = "{" + "% if enabled %" + "}"

        text_cases = [
            ("macos-path", "notes.md", f"path={macos_path}\n"),
            ("linux-path", "helper.py", f'P = "{linux_path}"\n'),
            ("file-uri", "notes.md", f"see {file_uri}\n"),
            ("private-key", "notes.txt", f"{priv_key}\n"),
            ("jinja-var", "notes.md", f"hello {jinja_var}\n"),
            ("jinja-tag", "notes.md", f"hello {jinja_tag}\n"),
        ]
        for label, fname, body in text_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "hygiene"
                create_valid_icm_repo(target)
                write_text(target / fname, body)
                res = run_harness("verify", str(target))
                self.assertEqual(res.returncode, 1, f"expected hygiene failure for {label}")

        # Forbidden .env / .env.local inside TemporaryDirectory only
        for env_name in (".env", ".env.local"):
            with self.subTest(env=env_name), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "env-hygiene"
                create_valid_icm_repo(target)
                write_text(target / env_name, "SECRET=123\n")
                res = run_harness("verify", str(target))
                self.assertEqual(res.returncode, 1, f"expected failure for {env_name}")

        # .env.example and GitHub Actions expressions in .github/workflows/ are allowed
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "allowed-exceptions"
            create_valid_icm_repo(target)
            write_text(target / ".env.example", "API_KEY=changeme\n")
            gha_expr = "$" + "{" + "{ matrix.python-version }" + "}"
            write_text(
                target / ".github" / "workflows" / "ci.yml",
                f"name: CI\non: [push]\njobs:\n  test:\n    runs-on: {gha_expr}\n",
            )
            res = run_harness("verify", str(target))
            self.assertEqual(res.returncode, 0, res.stderr or res.stdout)

    def test_verify_dogfood_current_repository(self) -> None:
        res = run_harness("verify", ".")
        self.assertEqual(res.returncode, 0, res.stderr or res.stdout)


if __name__ == "__main__":
    unittest.main()
