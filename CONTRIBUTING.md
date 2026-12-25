# Contributing to Harness Habits

Thank you for contributing.

## Pull Requests & Commit Format

This repository uses [Conventional Commits](https://www.conventionalcommits.org/) with `release-please` to automate Semantic Versioning and changelogs:

- `feat: ...` — triggers a minor version bump
- `fix: ...` — triggers a patch version bump
- `feat!: ...` or `BREAKING CHANGE:` — triggers a major version bump
- `docs:`, `chore:`, `ci:`, `refactor:` — maintenance changes

## Local Verification

Run the repository checks defined in `.github/workflows/ci.yml` before opening a pull request.


## Reporting Issues

Use the structured issue forms under `.github/ISSUE_TEMPLATE/` for bugs and feature requests. For security issues, see [SECURITY.md](SECURITY.md).
