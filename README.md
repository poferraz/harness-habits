<p align="center">
  <img src="assets/harness-mark.png" alt="Harness Habits mark" width="120">
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
  <img alt="Harness Habits" src="assets/banner-light.svg">
</picture>

[![CI](https://github.com/poferraz/harness-habits/actions/workflows/ci.yml/badge.svg)](https://github.com/poferraz/harness-habits/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/poferraz/harness-habits/badge)](https://scorecard.dev/viewer/?uri=github.com/poferraz/harness-habits)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Distilling Clouds Against Humanity's Enterprise Engineering Habits into a lightweight ICM agent harness with an archive-first grill gate.**

Built on [ChiefGyk3D/Clouds-Against-Humanity](https://github.com/ChiefGyk3D/Clouds-Against-Humanity/blob/main/docs/wiki/Enterprise-Engineering-Habits.md) (`Apache-2.0`) and [ICM (`arXiv:2603.16021`)](https://arxiv.org/abs/2603.16021) (`MIT`). See [CREDITS.md](CREDITS.md).

---

## How the Archive-First Loop Works

<p align="center">
  <img src="assets/habit-loop.svg" alt="Harness Habits execution loop: plan (grill) -> archive (SHA-256) -> apply -> verify, with rollback from _archive/">
</p>

1. **`plan` (read-only Grill-Me gate):** Scans the target repository for existing instruction files (including `.cursorrules`), detects macOS/Windows case-folded collisions and symlink escapes, and prints a numbered impact report without touching disk.
2. **`archive` (SHA-256 snapshot):** Copies any file scheduled for replacement or `.gitignore` append into `_archive/pre-harness-<timestamp>/` with a SHA-256 `manifest.json` before writing anything. Zero hard deletes.
3. **`apply` (core payload + guards):** Writes the 7-file core harness (`AGENTS.md`, `CONTEXT.md`, `docs/`, `stages/00_bootstrap/`), optional 1-line runtime pointers (`CLAUDE.md`, `GEMINI.md`), and the default-deny `.gitignore` block.
4. **`verify` (read-only ICM walk test):** Checks `AGENTS.md` line budget (`<= 60`), case-exact relative links, cold-start token estimate (`< 4,000`), and secret/path hygiene, writing a dated receipt to `check.md`.
5. **`rollback` (verified restore):** Restores pre-harness originals from `_archive/pre-harness-<timestamp>/` after verifying every SHA-256 checksum, keeping `_archive/` intact for audit.

---

## Quickstart

### Install via Skills CLI

```bash
npx skills add poferraz/harness-habits
```

### Direct Clone (Antigravity, Codex, Gemini CLI, Claude Code)

```bash
# Antigravity, Codex, Gemini CLI
git clone https://github.com/poferraz/harness-habits.git ~/.agents/skills/harness-habits

# Claude Code
git clone https://github.com/poferraz/harness-habits.git ~/.claude/skills/harness-habits
```

### Local CLI (`tools/harness.py`)

```bash
# 1. Read-only impact plan and Grill-Me prompts
python3 tools/harness.py plan /path/to/repo

# 2. Archive-first install (prompts unless --yes is passed)
python3 tools/harness.py apply /path/to/repo

# 3. Read-only ICM walk test and hygiene check
python3 tools/harness.py verify /path/to/repo

# 4. SHA-256 verified restore from _archive/
python3 tools/harness.py rollback /path/to/repo
```

---

## Repository Structure

- [CREDITS.md](CREDITS.md) — Upstream attribution and licenses (`Apache-2.0` + `MIT`)
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) — Top 3 risks, mitigations, and accepted trade-offs
- [docs/RUNBOOK.md](docs/RUNBOOK.md) — Bootstrap, verify, rotate, and archive-first rollback
- [CONTRIBUTING.md](CONTRIBUTING.md) — Local development and Conventional Commits workflow
- [SECURITY.md](SECURITY.md) — Private vulnerability reporting
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Community standards
- [docs/README.md](docs/README.md) — Documentation index
- [.github/workflows/](.github/workflows/ci.yml) — CI, `release-please` SemVer releases, and OpenSSF Scorecard

---

## Releases

Versioning and changelogs are automated with [release-please](release-please-config.json) using [Conventional Commits](https://www.conventionalcommits.org/).

## License

[MIT](LICENSE) © 2026 Paulo Ferraz
