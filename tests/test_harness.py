"""Black-box acceptance tests for tools/harness.py (Stages 02-04)."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HARNESS_PY = REPO_ROOT / "tools" / "harness.py"


def run_harness(
    *args: str, cwd: Path | None = None, stdin_text: str | None = None
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(HARNESS_PY), *args],
        cwd=str(cwd or REPO_ROOT),
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
    )


def snapshot_tree(
    root: Path, *, exclude_archive: bool = False
) -> dict[str, tuple[str, object, int]]:
    """Capture relative paths, types, content/link target, and mtime_ns."""
    entries: dict[str, tuple[str, object, int]] = {}
    for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        if exclude_archive and "_archive" in dirnames:
            dirnames.remove("_archive")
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

    def test_verify_fails_cleanly_on_dangling_internal_symlink(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "dangling-symlink"
            create_valid_icm_repo(target)
            os.symlink("nonexistent.md", target / "broken_link.md")

            res = run_harness("verify", str(target), "--json")
            self.assertEqual(res.returncode, 1, res.stderr or res.stdout)
            payload = json.loads(res.stdout)
            self.assertEqual(payload["status"], "fail")
            self.assertTrue(
                any("broken_link.md" in item or "symlink" in item.lower() for item in payload["failures"]),
                f"expected dangling symlink failure, got {payload['failures']}",
            )

    def test_verify_dogfood_current_repository(self) -> None:
        res = run_harness("verify", ".")
        self.assertEqual(res.returncode, 0, res.stderr or res.stdout)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_single_archive_dir(target: Path) -> Path:
    archive_root = target / "_archive"
    dirs = sorted(p for p in archive_root.iterdir() if p.is_dir() and p.name.startswith("pre-harness-"))
    assert len(dirs) == 1, f"expected 1 archive dir, found {dirs}"
    return dirs[0]


class TestApplyAndRollbackCommands(unittest.TestCase):
    CORE_PATHS = (
        "AGENTS.md",
        "CONTEXT.md",
        "docs/THREAT-MODEL.md",
        "docs/RUNBOOK.md",
        "docs/LESSONS.md",
        "stages/00_bootstrap/CONTEXT.md",
        "stages/00_bootstrap/check.md",
    )
    GITHUB_PACK_PATHS = (
        "SECURITY.md",
        ".github/PULL_REQUEST_TEMPLATE.md",
        ".github/dependabot.yml",
        ".github/workflows/scorecard.yml",
    )

    def test_empty_repo_apply_verify_rollback_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "fresh-repo"
            target.mkdir()

            res_apply = run_harness(
                "apply",
                str(target),
                "--project-name",
                "WidgetApp",
                "--summary",
                "Widget summary line.",
                "--yes",
            )
            self.assertEqual(res_apply.returncode, 0, res_apply.stderr or res_apply.stdout)

            for rel in self.CORE_PATHS + ("CLAUDE.md", "GEMINI.md", ".gitignore"):
                self.assertTrue((target / rel).is_file(), f"missing installed file: {rel}")

            agents_text = (target / "AGENTS.md").read_text(encoding="utf-8")
            context_text = (target / "CONTEXT.md").read_text(encoding="utf-8")
            self.assertIn("WidgetApp", agents_text)
            self.assertIn("Widget summary line.", agents_text)
            self.assertIn("WidgetApp", context_text)
            self.assertEqual((target / "CLAUDE.md").read_text(encoding="utf-8"), "@AGENTS.md\n")
            self.assertEqual((target / "GEMINI.md").read_text(encoding="utf-8"), "@./AGENTS.md\n")

            archive_dir = find_single_archive_dir(target)
            manifest = json.loads((archive_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema_version"], 1)
            self.assertEqual(manifest["project_name"], "WidgetApp")
            self.assertEqual(manifest["replaced"], [])
            self.assertEqual(manifest["appended"], [])
            self.assertIn("AGENTS.md", manifest["newly_created"])
            self.assertIn("docs", manifest["created_dirs"])

            res_verify = run_harness("verify", str(target))
            self.assertEqual(res_verify.returncode, 0, res_verify.stderr or res_verify.stdout)

            res_rollback = run_harness("rollback", str(target))
            self.assertEqual(res_rollback.returncode, 0, res_rollback.stderr or res_rollback.stdout)

            for rel in self.CORE_PATHS + ("CLAUDE.md", "GEMINI.md", ".gitignore"):
                self.assertFalse((target / rel).exists(), f"rollback left file behind: {rel}")
            for d in ("docs", "stages"):
                self.assertFalse((target / d).exists(), f"rollback left empty dir behind: {d}")
            self.assertTrue(archive_dir.is_dir(), "rollback must preserve _archive/")

    def test_messy_repo_abort_apply_idempotency_and_rollback(self) -> None:
        orig_agents = b"# Existing Team Rules\nDo not delete.\n"
        orig_claude = b"Old custom claude instructions\n"
        orig_cursorrules = b"legacy-cursor-rule=1\n"
        orig_gitignore = b"*.log\ndist/"  # intentionally no trailing newline
        orig_context = b"# Existing Context\n"

        # 1. Interactive confirmation abort ('n' and EOF) leaves target byte-identical with no _archive/
        for stdin_val in ("n\n", ""):
            with self.subTest(stdin=repr(stdin_val)), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "abort-repo"
                target.mkdir()
                (target / "AGENTS.md").write_bytes(orig_agents)
                (target / "CLAUDE.md").write_bytes(orig_claude)
                (target / ".cursorrules").write_bytes(orig_cursorrules)
                (target / ".gitignore").write_bytes(orig_gitignore)
                (target / "CONTEXT.md").write_bytes(orig_context)

                before = snapshot_tree(target)
                res = run_harness("apply", str(target), stdin_text=stdin_val)
                self.assertEqual(res.returncode, 2, res.stderr or res.stdout)
                self.assertEqual(before, snapshot_tree(target))
                self.assertFalse((target / "_archive").exists())

        # 2. Approved apply --yes --github-pack -> idempotent re-apply -> verify -> rollback
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "messy-repo"
            target.mkdir()
            (target / "AGENTS.md").write_bytes(orig_agents)
            (target / "CLAUDE.md").write_bytes(orig_claude)
            (target / ".cursorrules").write_bytes(orig_cursorrules)
            (target / ".gitignore").write_bytes(orig_gitignore)
            (target / "CONTEXT.md").write_bytes(orig_context)

            res_apply = run_harness("apply", str(target), "--github-pack", "--yes")
            self.assertEqual(res_apply.returncode, 0, res_apply.stderr or res_apply.stdout)

            # Verify archive backups and SHA-256 hashes in manifest.json
            archive_dir = find_single_archive_dir(target)
            manifest = json.loads((archive_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema_version"], 1)

            replaced_by_path = {e["path"]: e for e in manifest["replaced"]}
            appended_by_path = {e["path"]: e for e in manifest["appended"]}
            self.assertEqual(
                set(replaced_by_path.keys()), {"AGENTS.md", "CLAUDE.md", "CONTEXT.md"}
            )
            self.assertEqual(set(appended_by_path.keys()), {".gitignore"})

            expected_originals = {
                "AGENTS.md": orig_agents,
                "CLAUDE.md": orig_claude,
                "CONTEXT.md": orig_context,
                ".gitignore": orig_gitignore,
            }
            for rel, orig_bytes in expected_originals.items():
                entry = replaced_by_path.get(rel) or appended_by_path[rel]
                self.assertEqual(entry["sha256"], sha256_bytes(orig_bytes))
                backup_file = archive_dir / entry["backup"]
                self.assertTrue(backup_file.is_file())
                self.assertEqual(backup_file.read_bytes(), orig_bytes)

            # Legacy .cursorrules preserved untouched
            self.assertEqual((target / ".cursorrules").read_bytes(), orig_cursorrules)
            # GitHub pack installed
            for rel in self.GITHUB_PACK_PATHS:
                self.assertTrue((target / rel).is_file(), f"missing github-pack file: {rel}")

            # .gitignore preserves original lines and appends default-deny cleanly
            gi_text = (target / ".gitignore").read_text(encoding="utf-8")
            self.assertTrue(gi_text.startswith("*.log\ndist/\n"))
            self.assertEqual(gi_text.count("# --- harness-habits default-deny ---"), 1)

            # Second apply --yes --github-pack is idempotent (no duplicate block, all SKIP)
            res_plan2 = run_harness("plan", str(target), "--github-pack", "--json")
            self.assertEqual(res_plan2.returncode, 0, res_plan2.stderr or res_plan2.stdout)
            plan2 = json.loads(res_plan2.stdout)
            self.assertTrue(all(a["action"] == "SKIP" for a in plan2["actions"]))

            res_apply2 = run_harness("apply", str(target), "--github-pack", "--yes")
            self.assertEqual(res_apply2.returncode, 0, res_apply2.stderr or res_apply2.stdout)
            self.assertEqual(
                (target / ".gitignore")
                .read_text(encoding="utf-8")
                .count("# --- harness-habits default-deny ---"),
                1,
            )

            res_verify = run_harness("verify", str(target))
            self.assertEqual(res_verify.returncode, 0, res_verify.stderr or res_verify.stdout)

            # Rollback restores exact original bytes and removes newly added files/dirs
            res_rb = run_harness("rollback", str(target), "--archive", str(archive_dir))
            self.assertEqual(res_rb.returncode, 0, res_rb.stderr or res_rb.stdout)
            for rel, orig_bytes in expected_originals.items():
                self.assertEqual((target / rel).read_bytes(), orig_bytes)
            self.assertEqual((target / ".cursorrules").read_bytes(), orig_cursorrules)
            for rel in ("GEMINI.md", "docs/RUNBOOK.md", "stages/00_bootstrap/CONTEXT.md") + self.GITHUB_PACK_PATHS:
                self.assertFalse((target / rel).exists(), f"rollback did not remove {rel}")
            for d in ("docs", "stages", ".github"):
                self.assertFalse((target / d).exists(), f"rollback left dir behind: {d}")
            self.assertTrue((target / "_archive").is_dir())

    def test_apply_refuses_collisions_before_creating_archive(self) -> None:
        cases = ("case_file", "case_parent_dir", "symlink_dest")
        for label in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                outside = base / "outside.md"
                write_text(outside, "outside\n")
                target = base / "collision-repo"
                target.mkdir()

                if label == "case_file":
                    write_text(target / "context.md", "# lowercase\n")
                elif label == "case_parent_dir":
                    write_text(target / "Docs" / "notes.txt", "notes\n")
                elif label == "symlink_dest":
                    os.symlink(outside, target / "AGENTS.md")

                before = snapshot_tree(target)
                res = run_harness("apply", str(target), "--yes")
                self.assertEqual(res.returncode, 1, res.stderr or res.stdout)
                self.assertEqual(before, snapshot_tree(target))
                self.assertFalse((target / "_archive").exists())

    def test_rollback_guards_tampered_backup_traversal_and_dry_run(self) -> None:
        # 1. Tampered backup fails SHA-256 check before modifying target
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "tamper-repo"
            target.mkdir()
            write_text(target / "AGENTS.md", "# Original\n")
            res_apply = run_harness("apply", str(target), "--yes")
            self.assertEqual(res_apply.returncode, 0, res_apply.stderr or res_apply.stdout)

            archive_dir = find_single_archive_dir(target)
            write_text(archive_dir / "files" / "AGENTS.md", "# Tampered backup\n")

            before = snapshot_tree(target, exclude_archive=True)
            res_rb = run_harness("rollback", str(target))
            self.assertEqual(res_rb.returncode, 1)
            self.assertEqual(before, snapshot_tree(target, exclude_archive=True))

        # 2. --dry-run exits 0 without mutating target
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "dryrun-repo"
            target.mkdir()
            write_text(target / "AGENTS.md", "# Original\n")
            res_apply = run_harness("apply", str(target), "--yes")
            self.assertEqual(res_apply.returncode, 0, res_apply.stderr or res_apply.stdout)

            before = snapshot_tree(target)
            res_dry = run_harness("rollback", str(target), "--dry-run")
            self.assertEqual(res_dry.returncode, 0, res_dry.stderr or res_dry.stdout)
            self.assertEqual(before, snapshot_tree(target))

        # 3. Malicious manifest traversal / absolute / symlink escape rejected before mutating target
        malicious_cases = ("traversal_newly_created", "absolute_replaced", "symlink_escape")
        for label in malicious_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                outside_secret = base / "escape.txt"
                write_text(outside_secret, "keep-me\n")
                outside_dir = base / "outside_dir"
                outside_dir.mkdir()
                write_text(outside_dir / "victim.md", "victim\n")

                target = base / "malicious-repo"
                target.mkdir()
                write_text(target / "AGENTS.md", "# Original\n")
                res_apply = run_harness("apply", str(target), "--yes")
                self.assertEqual(res_apply.returncode, 0, res_apply.stderr or res_apply.stdout)

                archive_dir = find_single_archive_dir(target)
                manifest_path = archive_dir / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

                if label == "traversal_newly_created":
                    manifest["newly_created"] = ["../escape.txt"]
                elif label == "absolute_replaced":
                    manifest["replaced"][0]["path"] = str(outside_secret)
                elif label == "symlink_escape":
                    os.symlink(outside_dir, target / "escape_link")
                    manifest["newly_created"] = ["escape_link/victim.md"]

                manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

                before = snapshot_tree(target, exclude_archive=True)
                res_rb = run_harness("rollback", str(target))
                self.assertEqual(res_rb.returncode, 1, f"expected refusal for {label}")
                self.assertEqual(before, snapshot_tree(target, exclude_archive=True))
                self.assertEqual(outside_secret.read_text(encoding="utf-8"), "keep-me\n")
                self.assertEqual((outside_dir / "victim.md").read_text(encoding="utf-8"), "victim\n")

    def test_rollback_rejects_reserved_git_and_archive_paths_in_manifest(self) -> None:
        for reserved_path in (".git/HEAD", "_archive/keep.txt"):
            with self.subTest(path=reserved_path), tempfile.TemporaryDirectory() as tmp:
                target = Path(tmp) / "reserved-guard"
                target.mkdir()
                write_text(target / "AGENTS.md", "# Original\n")
                write_text(target / ".git" / "HEAD", "ref: refs/heads/main\n")
                write_text(target / "_archive" / "keep.txt", "keep\n")

                res_apply = run_harness("apply", str(target), "--yes")
                self.assertEqual(res_apply.returncode, 0, res_apply.stderr or res_apply.stdout)

                archive_dir = find_single_archive_dir(target)
                manifest_path = archive_dir / "manifest.json"
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                manifest["newly_created"] = [reserved_path]
                manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")

                before = snapshot_tree(target, exclude_archive=True)
                res_rb = run_harness("rollback", str(target))
                self.assertEqual(res_rb.returncode, 1, f"expected refusal for {reserved_path}")
                self.assertEqual(before, snapshot_tree(target, exclude_archive=True))
                self.assertEqual((target / ".git" / "HEAD").read_text(encoding="utf-8"), "ref: refs/heads/main\n")
                self.assertEqual((target / "_archive" / "keep.txt").read_text(encoding="utf-8"), "keep\n")


class TestRepositoryReleaseReadiness(unittest.TestCase):
    EXPECTED_STAGES = (
        "00_bootstrap",
        "01_template",
        "02_cli-plan-verify",
        "03_brand-and-apply",
        "04_release",
    )

    def test_agents_md_within_line_budget(self) -> None:
        agents = REPO_ROOT / "AGENTS.md"
        self.assertTrue(agents.is_file())
        lines = agents.read_text(encoding="utf-8").splitlines()
        self.assertLessEqual(len(lines), 60, f"AGENTS.md has {len(lines)} lines (> 60)")

    def test_skill_md_retains_required_frontmatter(self) -> None:
        skill = REPO_ROOT / "SKILL.md"
        self.assertTrue(skill.is_file())
        text = skill.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("---\n"), "SKILL.md must start with YAML frontmatter")
        end = text.find("\n---", 3)
        self.assertNotEqual(end, -1, "SKILL.md missing closing frontmatter delimiter")
        fm: dict[str, str] = {}
        for line in text[4:end].splitlines():
            if ":" in line and not line.lstrip().startswith("#"):
                k, v = line.split(":", 1)
                fm[k.strip()] = v.strip().strip("\"'")
        for key in ("name", "description", "license"):
            self.assertTrue(fm.get(key), f"SKILL.md frontmatter missing non-empty '{key}'")

    def test_ci_workflow_runs_unittest_and_harness_verify(self) -> None:
        ci = REPO_ROOT / ".github" / "workflows" / "ci.yml"
        self.assertTrue(ci.is_file())
        text = ci.read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^permissions:\s*\{\}\s*$")
        self.assertRegex(text, r"(?m)^concurrency:\s*$")
        self.assertIn("python3 -I -m unittest discover -s tests", text)
        self.assertIn("python3 -I tools/harness.py verify . --strict-placeholders", text)

    def test_all_stages_have_context_and_passing_check_receipts(self) -> None:
        for stage in self.EXPECTED_STAGES:
            with self.subTest(stage=stage):
                stage_dir = REPO_ROOT / "stages" / stage
                ctx = stage_dir / "CONTEXT.md"
                chk = stage_dir / "check.md"
                self.assertTrue(ctx.is_file(), f"missing {ctx}")
                self.assertTrue(chk.is_file(), f"missing {chk}")
                first_line = chk.read_text(encoding="utf-8").splitlines()[:1] or [""]
                self.assertEqual(first_line[0].strip(), "pass", f"{chk} line 1 is not 'pass'")


class TestBundleDSupplyChainHardening(unittest.TestCase):
    WORKFLOW_FILES = (
        REPO_ROOT / ".github" / "workflows" / "ci.yml",
        REPO_ROOT / ".github" / "workflows" / "scorecard.yml",
        REPO_ROOT / ".github" / "workflows" / "release-please.yml",
        REPO_ROOT / "template" / "github-pack" / ".github" / "workflows" / "scorecard.yml",
    )

    def test_workflows_pin_shas_least_privilege_timeouts_and_checkout_creds(self) -> None:
        discovered = sorted(
            list((REPO_ROOT / ".github" / "workflows").glob("*.yml"))
            + list((REPO_ROOT / "template" / "github-pack" / ".github" / "workflows").glob("*.yml"))
        )
        self.assertEqual(discovered, sorted(self.WORKFLOW_FILES))

        total_uses = 0
        total_checkouts = 0
        sha_pin_re = re.compile(r"^[^@\s]+@[0-9a-f]{40}\s+#\s+v\d")

        for wf in discovered:
            with self.subTest(workflow=str(wf.relative_to(REPO_ROOT))):
                text = wf.read_text(encoding="utf-8")
                lines = text.splitlines()

                # Top-level permissions: {} and no read-all / write-all anywhere
                self.assertRegex(text, r"(?m)^permissions:\s*\{\}\s*$")
                self.assertNotRegex(text, r"\b(write-all|read-all)\b")

                # Every job under jobs: must declare timeout-minutes and scoped permissions
                in_jobs = False
                job_blocks: list[tuple[str, list[str]]] = []
                cur_job: str | None = None
                cur_lines: list[str] = []
                for line in lines:
                    if re.match(r"^jobs:\s*$", line):
                        in_jobs = True
                        continue
                    if in_jobs:
                        if line and not line.startswith(" ") and not line.startswith("#"):
                            break
                        m_job = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
                        if m_job:
                            if cur_job is not None:
                                job_blocks.append((cur_job, cur_lines))
                            cur_job = m_job.group(1)
                            cur_lines = []
                        elif cur_job is not None:
                            cur_lines.append(line)
                if cur_job is not None:
                    job_blocks.append((cur_job, cur_lines))

                self.assertGreaterEqual(len(job_blocks), 1, f"{wf} has no parsed jobs")
                for job_name, jlines in job_blocks:
                    self.assertTrue(
                        any(re.match(r"^\s{4}timeout-minutes:\s*\d+\s*$", jl) for jl in jlines),
                        f"{wf} job '{job_name}' missing timeout-minutes",
                    )
                    perm_idx = next(
                        (i for i, jl in enumerate(jlines) if re.match(r"^\s{4}permissions:\s*$", jl)),
                        None,
                    )
                    self.assertIsNotNone(
                        perm_idx,
                        f"{wf} job '{job_name}' missing scoped permissions block",
                    )
                    perm_entries: list[str] = []
                    for jl in jlines[perm_idx + 1 :]:
                        if not jl.strip() or jl.lstrip().startswith("#"):
                            continue
                        if len(jl) - len(jl.lstrip(" ")) <= 4:
                            break
                        perm_entries.append(jl)
                    self.assertGreaterEqual(
                        len(perm_entries),
                        1,
                        f"{wf} job '{job_name}' permissions block has no entries",
                    )
                    for pe in perm_entries:
                        self.assertRegex(
                            pe,
                            r"^\s{6}[a-z-]+:\s*(read|write|none)\s*$",
                            f"{wf} job '{job_name}' invalid permission entry: {pe!r}",
                        )

                # Every uses: line must be pinned to a 40-char hex SHA with a # v... tag comment
                for idx, line in enumerate(lines):
                    m_uses = re.match(r"^\s*(?:-\s+)?uses:\s*(.+?)\s*$", line)
                    if not m_uses:
                        continue
                    total_uses += 1
                    uses_val = m_uses.group(1)
                    self.assertRegex(
                        uses_val,
                        sha_pin_re,
                        f"{wf}:{idx + 1} uses mutable/uncommented ref: {uses_val!r}",
                    )
                    if uses_val.startswith("actions/checkout@"):
                        total_checkouts += 1
                        uses_indent = len(line) - len(line.lstrip(" "))
                        step_indent = uses_indent - 2 if line.lstrip(" ").startswith("- ") else uses_indent
                        step_block: list[str] = []
                        for follow in lines[idx + 1 :]:
                            if follow.strip() and not follow.lstrip().startswith("#"):
                                f_indent = len(follow) - len(follow.lstrip(" "))
                                if f_indent < step_indent or (
                                    f_indent == step_indent and follow.lstrip(" ").startswith("- ")
                                ):
                                    break
                            step_block.append(follow)
                        self.assertTrue(
                            any(re.search(r"\bpersist-credentials:\s*false\b", s) for s in step_block),
                            f"{wf}:{idx + 1} actions/checkout missing 'persist-credentials: false'",
                        )

        self.assertGreaterEqual(total_uses, 6)
        self.assertGreaterEqual(total_checkouts, 3)

    def test_dependabot_configs_define_7_day_cooldown_and_groups(self) -> None:
        configs = (
            REPO_ROOT / ".github" / "dependabot.yml",
            REPO_ROOT / "template" / "github-pack" / ".github" / "dependabot.yml",
        )
        for cfg in configs:
            with self.subTest(config=str(cfg.relative_to(REPO_ROOT))):
                self.assertTrue(cfg.is_file())
                lines = cfg.read_text(encoding="utf-8").splitlines()

                cooldown_idx = next(
                    (i for i, ln in enumerate(lines) if re.match(r"^(\s+)cooldown:\s*$", ln)),
                    None,
                )
                self.assertIsNotNone(cooldown_idx, f"{cfg} missing cooldown:")
                cooldown_indent = len(lines[cooldown_idx]) - len(lines[cooldown_idx].lstrip(" "))
                cooldown_children = []
                for ln in lines[cooldown_idx + 1 :]:
                    if not ln.strip() or ln.lstrip().startswith("#"):
                        continue
                    if len(ln) - len(ln.lstrip(" ")) <= cooldown_indent:
                        break
                    cooldown_children.append(ln)
                self.assertTrue(
                    any(re.match(r"^\s+default-days:\s*7\s*$", ln) for ln in cooldown_children),
                    f"{cfg} cooldown block missing nested 'default-days: 7'",
                )

                groups_idx = next(
                    (i for i, ln in enumerate(lines) if re.match(r"^(\s+)groups:\s*$", ln)),
                    None,
                )
                self.assertIsNotNone(groups_idx, f"{cfg} missing groups:")
                groups_indent = len(lines[groups_idx]) - len(lines[groups_idx].lstrip(" "))
                group_children = []
                for ln in lines[groups_idx + 1 :]:
                    if not ln.strip() or ln.lstrip().startswith("#"):
                        continue
                    if len(ln) - len(ln.lstrip(" ")) <= groups_indent:
                        break
                    group_children.append(ln)
                ga_idx = next(
                    (i for i, ln in enumerate(group_children) if re.match(r"^\s+github-actions:\s*$", ln)),
                    None,
                )
                self.assertIsNotNone(ga_idx, f"{cfg} groups block missing nested 'github-actions:'")
                ga_indent = len(group_children[ga_idx]) - len(group_children[ga_idx].lstrip(" "))
                self.assertGreater(ga_indent, groups_indent)
                ga_children = []
                for ln in group_children[ga_idx + 1 :]:
                    if len(ln) - len(ln.lstrip(" ")) <= ga_indent:
                        break
                    ga_children.append(ln)
                self.assertTrue(
                    any(re.match(r"^\s+patterns:\s*$", ln) for ln in ga_children),
                    f"{cfg} github-actions group missing nested 'patterns:'",
                )

    def test_skill_md_and_plan_grill_prompt_3_warn_scorecard_requires_public_repo(self) -> None:
        skill_text = (REPO_ROOT / "SKILL.md").read_text(encoding="utf-8")
        self.assertRegex(
            skill_text,
            r"(?is)scorecard\.yml.*?\bpublic\b.*?GitHub repository",
        )

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "repo"
            target.mkdir()
            res = run_harness("plan", str(target), "--github-pack", "--json")
            self.assertEqual(res.returncode, 0, res.stderr or res.stdout)
            payload = json.loads(res.stdout)
            prompts = {p["number"]: p for p in payload["grill_prompts"]}
            self.assertIn(3, prompts)
            q3 = prompts[3]["question"]
            self.assertIn("scorecard.yml", q3)
            self.assertRegex(q3, r"(?i)\bpublic\b")

    def test_pr_and_issue_templates_enforce_atlas_redaction_and_not_verified(self) -> None:
        pr_templates = (
            REPO_ROOT / ".github" / "PULL_REQUEST_TEMPLATE.md",
            REPO_ROOT / "template" / "github-pack" / ".github" / "PULL_REQUEST_TEMPLATE.md",
        )
        for tpl in pr_templates:
            with self.subTest(template=str(tpl.relative_to(REPO_ROOT))):
                self.assertTrue(tpl.is_file())
                text = tpl.read_text(encoding="utf-8")
                self.assertIn("MITRE ATLAS High-Scrutiny Review", text)
                self.assertRegex(text, r"(?i)solid-box")
                self.assertRegex(text, r"(?i)never blur")
                self.assertIn("## Not Verified / Residual Gaps", text)

        issue_forms = sorted(
            p for p in (REPO_ROOT / ".github" / "ISSUE_TEMPLATE").glob("*.yml") if p.name != "config.yml"
        )
        self.assertGreaterEqual(len(issue_forms), 2)
        for form in issue_forms:
            with self.subTest(issue_form=str(form.relative_to(REPO_ROOT))):
                text = form.read_text(encoding="utf-8")
                self.assertRegex(text, r"(?i)redaction-first")
                self.assertRegex(text, r"(?i)solid-box")
                self.assertRegex(text, r"(?i)never blur")

        config_yml = REPO_ROOT / ".github" / "ISSUE_TEMPLATE" / "config.yml"
        self.assertTrue(config_yml.is_file())
        cfg_text = config_yml.read_text(encoding="utf-8")
        self.assertRegex(cfg_text, r"(?m)^blank_issues_enabled:\s*false\s*$")
        self.assertIn("SECURITY.md", cfg_text)


if __name__ == "__main__":
    unittest.main()
