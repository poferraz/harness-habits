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

**Distilling [ChiefGyk3D/Clouds-Against-Humanity](https://github.com/ChiefGyk3D/Clouds-Against-Humanity)'s Enterprise Engineering Habits into a lightweight ICM agent harness with an archive-first grill gate.**

> **Primary Attribution:** The 10 engineering habits in `harness-habits` come from [`docs/wiki/Enterprise-Engineering-Habits.md`](https://github.com/ChiefGyk3D/Clouds-Against-Humanity/blob/main/docs/wiki/Enterprise-Engineering-Habits.md) in **ChiefGyk3D/Clouds-Against-Humanity** (`Apache-2.0`), paired with **Interpretable Context Methodology / ICM** ([`arXiv:2603.16021`](https://arxiv.org/abs/2603.16021), `MIT`). See [CREDITS.md](CREDITS.md) for full licenses and citations.

---

## 60-Second Quickstart

Zero third-party runtime dependencies — requires only Python `3.11+` standard library.

### Option A: Local CLI (`tools/harness.py`)

```bash
# 1. Read-only preview: detect existing files, collisions, pat-down advisories, and plan_digest
python3 -I tools/harness.py plan <target-repo>

# 2. Archive-first install (bind with --expect-plan <digest> from step 1)
python3 -I tools/harness.py apply <target-repo> --expect-plan <digest>

# 3. Read-only ICM walk test (line cap, links/#anchors, tokens, smuggling, hygiene, PNG/JSON)
python3 -I tools/harness.py verify <target-repo> --strict-placeholders
# Optional: --deny-file <0600-path> and --allowlist <json-path> (reason + optional expiry)

# 4. SHA-256 verified restore from _archive/ (refuses on post-apply drift unless --force archives edits first)
python3 -I tools/harness.py rollback <target-repo>
```

Pass `--github-pack` on `plan`/`apply` to include optional `SECURITY.md`, `PULL_REQUEST_TEMPLATE.md`, `dependabot.yml` (7-day cooldown + grouping), and `scorecard.yml` (public GitHub repos only — skip or remove `scorecard.yml` for private repos).

### Option B: Agent Skill (`SKILL.md` Grill-Me Wrapper)

Install the skill for your coding agent, then ask it to run the [SKILL.md](SKILL.md) workflow on a repository:

```bash
# Skills CLI
npx skills add poferraz/harness-habits

# Or direct clone (Antigravity, Codex, Gemini CLI)
git clone https://github.com/poferraz/harness-habits.git ~/.agents/skills/harness-habits

# Or Claude Code
git clone https://github.com/poferraz/harness-habits.git ~/.claude/skills/harness-habits
```

The agent runs `plan` first, walks you through the numbered Grill-Me defaults (project identity, 1-line `CLAUDE.md`/`GEMINI.md` pointers, optional `--github-pack` noting `scorecard.yml` requires a public GitHub repo, `.gitignore` default-deny), waits for your confirmation, runs archive-first `apply --expect-plan <digest> --yes`, and confirms with `verify`.

---

## How the Archive-First Loop Works

<p align="center">
  <img src="assets/habit-loop.svg" alt="Harness Habits execution loop: plan (grill) -> archive (SHA-256) -> apply -> verify, with rollback from _archive/">
</p>

1. **`plan` (read-only Grill-Me gate + pat-down):** Scans the target repository for existing instruction files (including `.cursorrules`), runs Unicode/default-ignorable collision folding and `.git` lookalike checks (`GIT~1`, `.git.`, `.git `), inventories silent autorun configs (`.vscode/tasks.json`, `.devcontainer/`, `.claude/settings*.json`, `.git/hooks/`), runs a non-echoing prompt-smuggling scan over instruction files, and emits a `plan_digest` plus numbered impact report without touching disk.
2. **`archive` (SHA-256 snapshot):** Copies any file scheduled for replacement or `.gitignore` append into `_archive/pre-harness-<timestamp>/` with pre/post SHA-256 hashes in `manifest.json` before writing anything. Zero hard deletes.
3. **`apply` (plan-bound, atomic core payload + guards):** Verifies `--expect-plan <digest>` to block TOCTOU drift, writes atomically via same-directory `fsync` + `os.replace`, installs the 7-file epistemic core payload (`Not Verified` receipt line, `UNVERIFIED:` threat-model rule, `Last tested` runbook, `$0` Spend Ceiling & `VERIFY:` stage contract), optional 1-line runtime pointers (`CLAUDE.md`, `GEMINI.md`), default-deny `.gitignore`, and optional hardened `--github-pack` (40-char SHA pins, 7-day Dependabot cooldown, ATLAS PR template).
4. **`verify` (read-only ICM walk test):** Checks `AGENTS.md` line budget (`<= 60`), cold-start token estimate (`< 4,000`), case-exact relative links + `#heading-anchors` + GFM tables, value-silent token/ARN/UTF-16 scanning, `.env.example` placeholder audit, PNG metadata chunk allowlist, bounded strict JSON, monotonic dated stage-gate checks, non-echoing instruction-file prompt-smuggling checks, and optional `--deny-file` / `--allowlist`, writing a receipt with `Not Verified / Residual Gaps` to `check.md`.
5. **`rollback` (drift-safe verified restore):** Restores pre-harness originals from `_archive/pre-harness-<timestamp>/` after verifying every SHA-256 checksum and checking `written_sha256` against post-apply drift (refuses if files were edited unless `--force` archives drifted edits into `_archive/pre-rollback-<timestamp>/`), keeping `_archive/` intact for audit.

---

## Safety & Archive-First Overview

- **Strict separation of duties & TOCTOU binding (Habits #2 & #4):** Read-only `plan` and `verify` never mutate target repositories; `apply --expect-plan <digest>` refuses stale plans before creating `_archive/` or touching disk, and writes atomically via same-directory `fsync` + `os.replace`.
- **Zero hard deletes & drift protection:** Replaced or appended files are archived to `_archive/pre-harness-<timestamp>/files/` with pre/post SHA-256 hashes in `manifest.json`; `rollback` refuses on post-apply edits unless `--force` archives drifted files into `_archive/pre-rollback-<timestamp>/` first.
- **Cross-platform Unicode & collision guards:** `plan` folds NFC + default-ignorable/zero-width/bidi/variation-selector code points (`\u017f`, `\u212a`, NFD/NFC), blocks hidden-Unicode or `.git` lookalike paths (`GIT~1`, `.git.`, `.git `), and `rollback` rejects path traversal and tampered backups before restoring.
- **Untrusted-repo pat-down & hygiene:** `plan` surfaces `Security Advisories (HIGH-SIGNAL)` for workspace autorun triggers (`.vscode/tasks.json`, `.devcontainer/`, `.claude/settings*.json`, `.git/hooks/`, etc.) and `plan`/`verify` run a non-echoing (`PATH:LINE: CATEGORY [hash6]`) prompt-smuggling scan over instruction files; [SKILL.md](SKILL.md) treats inspected target files as untrusted data, never commands.

---

## Documentation & Repository Structure

- [SKILL.md](SKILL.md) — Agent skill entrypoint and interactive Grill-Me install gate
- [CREDITS.md](CREDITS.md) — Upstream attribution and licenses (`Apache-2.0` + `MIT`)
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) — Top 3 risks, mitigations, and accepted trade-offs
- [docs/RUNBOOK.md](docs/RUNBOOK.md) — Bootstrap, verify, rotate, and archive-first rollback
- [docs/LESSONS.md](docs/LESSONS.md) — Blameless append-only lessons log
- [docs/MULTI-AGENT-PLAYBOOK.md](docs/MULTI-AGENT-PLAYBOOK.md) — Opt-in L3 multi-agent review, revert-proof, and fail-closed hook playbook (`+0` default cold-start tokens)
- [docs/research/2026-12-25-cah-ecosystem-deep-dive.md](docs/research/2026-12-25-cah-ecosystem-deep-dive.md) — Ecosystem deep-dive audit (`Clouds-Against-Humanity` & companion repos)
- [docs/research/2026-12-26-academic-literature-sweep.md](docs/research/2026-12-26-academic-literature-sweep.md) — External academic literature sweep (`48` verified studies)
- [CONTRIBUTING.md](CONTRIBUTING.md) — Local development and Conventional Commits workflow
- [SECURITY.md](SECURITY.md) — Private vulnerability reporting
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Community standards
- [docs/README.md](docs/README.md) — Documentation index
- [.github/workflows/](.github/workflows/ci.yml) — CI (`unittest` + self-verify), `release-please`, and OpenSSF Scorecard

---

## Releases

Versioning and changelogs are automated with [release-please](release-please-config.json) using [Conventional Commits](https://www.conventionalcommits.org/).

## License

[MIT](LICENSE) © 2026 Paulo Ferraz
