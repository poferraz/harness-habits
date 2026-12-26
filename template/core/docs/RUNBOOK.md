# Runbook — <PROJECT_NAME>

Last tested: [YYYY-MM-DD or UNTESTED]

Written before you need it (Habit #7): bootstrap, verify, reset/rotate, and rollback.

## 1. Bootstrap

Prerequisites: `<PREREQ_1>`

- **Run:** `<SETUP_COMMAND>`
- **Expect:** Clean exit with local environment ready.
- **If not:** Check missing prerequisites, permissions, or env placeholders.
- **Undo:** Remove generated local artifacts or discard uncommitted changes.

## 2. Verify (Read-Only)

- **Run:** `<VERIFY_COMMAND>`
- **Expect:** `pass` with zero errors or unverified gaps hidden.
- **If not:** Fix the root issue before advancing stages — never weaken checks.
- **Undo:** Read-only (no files changed); record date and result in the active stage's `check.md`.

## 3. Reset / Rotate

- **Config reset:** **Run:** preview diff and archive replaced files under `_archive/`. **Expect:** updated config passes verify. **If not:** restore from `_archive/`. **Undo:** copy original files back from `_archive/`.
- **Secret rotation:** **Run:** locate secret in `<WHERE_SECRETS_LIVE>` and rotate at provider. **Expect:** old credential rejected and verify passes. **If not:** revoke all active sessions/keys immediately. **Undo:** issue a new key (old keys cannot be un-rotated) and log in [LESSONS.md](LESSONS.md).

## 4. Teardown / Rollback

- **Trigger:** Failed verification, broken behavior after a change, or suspected secret/config drift.
- **Uncommitted edits:** **Run:** `git status` then `git restore <file>`. **Expect:** clean working tree. **If not:** stash or inspect diff first. **Undo:** discarded uncommitted work is unrecoverable.
- **Committed edits:** **Run:** `git revert <commit>` (avoid rewriting shared history). **Expect:** prior behavior restored. **If not:** resolve conflict on a new commit. **Undo:** revert the revert commit.
- **Archived files:** **Run:** restore from `_archive/pre-harness-<timestamp>/`. **Expect:** original SHA-256 bytes restored. **If not:** inspect `_archive/.../manifest.json`. **Undo:** re-apply template cleanly.
- **Irreversible limits:** File-level `_archive/` and `git revert` cannot undo external API calls, sent emails/webhooks, published packages, rotated/revoked keys, or remote database mutations.
