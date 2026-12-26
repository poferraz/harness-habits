## Summary

<!-- Explain what this pull request changes and why (Habit #1). -->

## Type of Change

- [ ] `feat:` new feature (minor release)
- [ ] `fix:` bug fix (patch release)
- [ ] `docs:` documentation update
- [ ] `chore:` / `ci:` / `refactor:` maintenance

## Verification

- [ ] Local tests / checks ran after final edit (`python3 -I -m unittest discover -s tests -v` and `python3 -I tools/harness.py verify . --strict-placeholders`)
- [ ] Updated README or docs if public behavior changed
- [ ] No secrets, `.env` files, tokens, or local machine paths/usernames included
- [ ] Screenshots redacted cleanly (cropped URL bars/usernames; solid-box redactions only — never blur)

## MITRE ATLAS High-Scrutiny Review

If this PR modifies `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.github/`, or adds/changes dependencies:

- [ ] Instruction/prompt and workflow changes reviewed for hidden directives, indirect prompt injection, or mutable external action/package refs
- [ ] Newly added package names, GitHub Actions SHAs, and permissions verified from primary sources (or N/A)
- [ ] Co-modified rule/guard + verification test changes flagged for extra human review (or N/A)

## Not Verified / Residual Gaps

<!-- List any checks, environments, or edge cases not verified here (or state "None"). -->
- Date: `[yyyy-mm-dd]`
- Gaps / unverified items: `[none or list specific gaps]`
