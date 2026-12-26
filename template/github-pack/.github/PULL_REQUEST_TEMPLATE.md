## Why

<!-- Explain why this change exists (Habit #1). -->

## How Verified

<!-- Paste the exact read-only check command, date, and observed result (Habit #9). -->
- Date: `<DATE>`
- Command: `<VERIFY_COMMAND>`
- Result: `<RESULT>`

## Risk & Rollback Check

- [ ] No secrets, `.env` files, private keys, or absolute local paths/usernames included.
- [ ] Screenshots redacted cleanly (cropped URL bars/usernames; solid-box redactions only — never blur).
- [ ] Replaced files are archived under `_archive/` or recoverable via `git revert`.
- [ ] Active stage `check.md` updated (if applicable).

## MITRE ATLAS High-Scrutiny Review

If this PR modifies `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.github/`, or adds/changes dependencies:

- [ ] Instruction/prompt and workflow changes reviewed for hidden directives, indirect prompt injection, or mutable external refs.
- [ ] Newly added package names, GitHub Actions SHAs, and permissions verified from primary sources (or N/A).
- [ ] Co-modified rule/guard + verification test changes flagged for extra human review (or N/A).

## Not Verified / Residual Gaps

<!-- List any checks, environments, or edge cases not verified here (or state "None"). -->
- `<RESIDUAL_GAPS>`
