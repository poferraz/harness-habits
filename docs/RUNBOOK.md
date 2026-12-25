# Runbook — Harness Habits

Written before we need it (Habit #7): bootstrap, verify, reset/rotate, and rollback.

## 1. Bootstrap (Local Prerequisites)

Requirements:
- Python `3.11+` (stdlib only for verification and future CLI)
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

# 2. Verify repo structure, hygiene, and contrast with repo-factory's outside judge
python3 -I <path-to-repo-factory>/_tools/verify_repo.py .
```

Stage 2/3 (upcoming): `python3 tools/harness.py verify .` will perform the ICM walk test and write a dated `check.md` receipt.

## 3. Reset / Rotate

- **Template updates (Copier):** Run `uvx copier update` from the repo root, inspect the diff, re-run verification checks, and commit with a Conventional Commit message explaining why.
- **Secrets:** `harness-habits` stores zero API keys or registry tokens (`enable_oidc_publish: false`). If a credential is accidentally committed, revoke/rotate it at the provider immediately, purge history, and record a blameless entry in [LESSONS.md](LESSONS.md).

## 4. Teardown / Rollback

- **Uncommitted changes:** `git status` to inspect, then `git restore <file>` for files you want to discard.
- **Committed changes:** Prefer `git revert <commit>` over force-pushing `main`.
- **Target repos installed via Stage 3 `harness.py` (upcoming):** Run `python3 tools/harness.py rollback <target>` or restore directly from `_archive/pre-harness-<timestamp>/`.
