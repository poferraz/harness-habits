# Runbook — <PROJECT_NAME>

Written before you need it (Habit #7): bootstrap, verify, reset/rotate, and rollback.

## 1. Bootstrap

List prerequisites and the shortest path to a working local setup:
- <PREREQ_1>
- <SETUP_COMMAND>

## 2. Verify (Read-Only)

Run checks that prove things work without changing state:
- <VERIFY_COMMAND>
- Record the date and exact result in the active stage's `check.md`.

## 3. Reset / Rotate

- **Config reset:** Compare changes before applying; archive replaced files under `_archive/`.
- **Secret rotation:** <WHERE_SECRETS_LIVE> -> rotate at provider -> re-verify -> log any incident in [LESSONS.md](LESSONS.md).

## 4. Teardown / Rollback

- **Uncommitted edits:** `git status` -> `git restore <file>`
- **Committed edits:** Prefer `git revert <commit>` over rewriting shared history.
- **Archived files:** Restore from `_archive/pre-harness-<timestamp>/`.
