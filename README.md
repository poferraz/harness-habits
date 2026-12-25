<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
  <img alt="Harness Habits" src="assets/banner-light.svg">
</picture>

[![CI](https://github.com/poferraz/harness-habits/actions/workflows/ci.yml/badge.svg)](https://github.com/poferraz/harness-habits/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/poferraz/harness-habits/badge)](https://scorecard.dev/viewer/?uri=github.com/poferraz/harness-habits)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Distilling Clouds Against Humanity's Enterprise Engineering Habits into a lightweight ICM agent harness with an archive-first grill gate.**

Distilling Clouds Against Humanity's Enterprise Engineering Habits into a lightweight ICM agent harness with an archive-first install gate.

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


---

## Repository Structure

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
