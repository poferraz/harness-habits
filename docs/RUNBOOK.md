# Runbook — Harness Habits

Last tested: 2026-12-25

Written before we need it (Habit #7): bootstrap, verify, reset/rotate, and rollback.

## 1. Bootstrap (Local Prerequisites)

Requirements:
- Python `3.11+` (stdlib only for the CLI and verification suite)
- Git
- Optional for updating the repo scaffold: `uv` / `uvx` (runs Copier without global installs)
- Optional for GitHub release/SEO checks: authenticated `gh` CLI

Check prerequisites:
```bash
python3 --version
git --version
```

## 2. Verify (Read-Only)

Run from repository root:
```bash
# 1. Confirm L0 routing file stays under 60 lines
wc -l AGENTS.md CONTEXT.md

# 2. Run the unit test suite (isolated Python mode)
python3 -I -m unittest discover -s tests -v

# 3. Run the read-only ICM walk test and hygiene scan (optionally add --check-out, --deny-file, or --allowlist)
python3 -I tools/harness.py verify . --strict-placeholders

# 4. Preview changes against a target repo without writing (read-only Grill-Me plan + pat-down)
python3 -I tools/harness.py plan <target>

# 5. Verify repo structure, hygiene, contrast, and live GitHub SEO with repo-factory's outside judge
python3 -I <path-to-repo-factory>/_tools/verify_repo.py . --check-remote poferraz/harness-habits
```

## 3. Reset / Rotate

- **Template updates (Copier):** Run `uvx copier update` from the repo root, inspect the diff, re-run verification checks, and commit with a Conventional Commit message explaining why.
- **Secrets:** `harness-habits` stores zero API keys or registry tokens (`enable_oidc_publish: false`). If a credential is accidentally committed, revoke/rotate it at the provider immediately, purge history, and record a blameless entry in [LESSONS.md](LESSONS.md).

## 4. Teardown / Rollback

- **Uncommitted changes:** `git status` to inspect, then `git restore <file>` for files you want to discard.
- **Committed changes:** Prefer `git revert <commit>` over force-pushing `main`.
- **Target repos installed via `python3 -I tools/harness.py apply <target> --expect-plan <digest>`:**
  ```bash
  # Preview restoration, removals, and any post-apply DRIFT without touching disk
  python3 -I tools/harness.py rollback <target> --dry-run

  # Restore backed-up originals (SHA-256 verified) and remove newly created files; keeps _archive/ intact
  # Refuses if files drifted after apply
  python3 -I tools/harness.py rollback <target>

  # If post-apply edits exist, archive drifted files to _archive/pre-rollback-<ts>/ before restoring
  python3 -I tools/harness.py rollback <target> --force
  ```
- **Irreversible limits:** File-level `_archive/` backups and `git revert` cannot undo external API calls, sent emails/webhooks, published releases/packages, rotated/revoked keys, or remote repository settings changes.
