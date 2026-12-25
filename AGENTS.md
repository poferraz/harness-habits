# Harness Habits

Lightweight ICM agent harness distilling **Clouds Against Humanity's** Enterprise Engineering Habits (`ChiefGyk3D/Clouds-Against-Humanity`, Apache-2.0) with **ICM** (`arXiv:2603.16021`, MIT) and an archive-first pre-install grill gate.

> Primary credit: engineering habits are extracted from [ChiefGyk3D/Clouds-Against-Humanity](https://github.com/ChiefGyk3D/Clouds-Against-Humanity/blob/main/docs/wiki/Enterprise-Engineering-Habits.md). See [CREDITS.md](CREDITS.md).

## Where Things Live

| Path | Role |
|---|---|
| [CONTEXT.md](CONTEXT.md) | L1 origin/credit statement, pipeline map, and stage status |
| [CREDITS.md](CREDITS.md) | Full upstream attribution and licenses |
| [SKILL.md](SKILL.md) | Agent skill entrypoint (companion wrapper for Grill-Me installs) |
| [tools/harness.py](tools/harness.py) | Zero-dep stdlib CLI (`plan`, `verify`, `apply`, `rollback`) |
| [tests/test_harness.py](tests/test_harness.py) | `unittest` suite covering plan, verify, apply, and rollback |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | Top 3 risks, mitigations, and explicitly accepted trade-offs |
| [docs/RUNBOOK.md](docs/RUNBOOK.md) | Bootstrap, verify, reset/rotate, and archive-first rollback |
| [docs/LESSONS.md](docs/LESSONS.md) | Blameless append-only lessons log |
| [stages/00_bootstrap/CONTEXT.md](stages/00_bootstrap/CONTEXT.md) | Stage 0 bootstrap contract and `check.md` receipt |
| [stages/01_template/CONTEXT.md](stages/01_template/CONTEXT.md) | Stage 1 template distillation contract and `check.md` receipt |
| [stages/02_cli-plan-verify/CONTEXT.md](stages/02_cli-plan-verify/CONTEXT.md) | Stage 2 read-only `plan`/`verify` contract and `check.md` receipt |
| [stages/03_brand-and-apply/CONTEXT.md](stages/03_brand-and-apply/CONTEXT.md) | Stage 3 `apply`/`rollback`, `SKILL.md`, and README branding receipt |
| [stages/04_release/CONTEXT.md](stages/04_release/CONTEXT.md) | Stage 4 release readiness, CI wiring, and pre-push approval gate |
| `template/` | Distilled 7-file core payload, `.gitignore` snippet, and opt-in GitHub pack |
| `assets/` | Top mark, habit-loop diagram, light/dark banners, and social preview |
| `.github/` | CI, `release-please`, OpenSSF Scorecard, and issue forms |

## Core Operating Rules

1. **Conventional Commits with "why" (Habit #1):** Use `feat:`, `fix:`, `docs:`, `chore:` and explain why the change exists.
2. **Separate checking from changing (Habits #2 & #4):** Keep read-only `plan`/`verify` strictly separate from mutating `apply`. Never hard-delete replaced files; quarantine them into `_archive/`.
3. **Stop at every check gate (Habit #6 & #9):** Never advance past a stage until its check passes and is recorded with a dated receipt in `check.md`.
4. **Thin context (ICM):** Keep `AGENTS.md` <= 60 lines and load only the active stage's `CONTEXT.md` plus its listed inputs.

`CLAUDE.md` (`@AGENTS.md`) and `GEMINI.md` (`@./AGENTS.md`) are 1-line runtime pointers. Do not duplicate content into them.
