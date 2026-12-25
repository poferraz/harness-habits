# CONTEXT — Harness Habits

## Primary Credit & Origin

The engineering discipline distilled in `harness-habits` comes **primarily from [ChiefGyk3D/Clouds-Against-Humanity](https://github.com/ChiefGyk3D/Clouds-Against-Humanity)** — specifically [`docs/wiki/Enterprise-Engineering-Habits.md`](https://github.com/ChiefGyk3D/Clouds-Against-Humanity/blob/main/docs/wiki/Enterprise-Engineering-Habits.md) (`Apache-2.0`).

This repository does **not** claim original authorship of those habits. It is a lightweight, open-source ICM extraction and installable wrapper that pairs:

- **Clouds Against Humanity (`Apache-2.0`)** — the 10 core Enterprise Engineering Habits.
- **Interpretable Context Methodology / ICM (`arXiv:2603.16021`, `MIT`)** — Van Clief & McDermott's folder-as-orchestration architecture.
- **Repo Factory (`MIT`)** — Copier, `release-please`, OpenSSF Scorecard, and verification scaffolding (`poferraz/repo-factory`).

Full licensing and citations live in [CREDITS.md](CREDITS.md).

## Build Pipeline (Self-Bootstrapping)

Each stage runs inside its own contract, ends at a read-only check (`check.md`), and waits for human sign-off before the next stage begins.

| Stage | Status | One Job | Check Gate |
|---|---|---|---|
| [00_bootstrap](stages/00_bootstrap/CONTEXT.md) | Done | Scaffold via `repo-factory`, add attribution, threat model, runbook, and lessons log | [pass](stages/00_bootstrap/check.md) (`d586621`) |
| [01_template](stages/01_template/CONTEXT.md) | Done | Distill the 10 habits + ICM primitives into an ultra-lightweight `template/` payload | [pass](stages/01_template/check.md) (`7` core files, `1,030` est. tokens) |
| [02_cli-plan-verify](stages/02_cli-plan-verify/CONTEXT.md) | Done | Implement read-only `plan` (with case-fold check) and `verify` in `tools/harness.py` | [pass](stages/02_cli-plan-verify/check.md) (`17` unit tests, `42+` links, `verify_repo.py` pass) |
| [03_brand-and-apply](stages/03_brand-and-apply/CONTEXT.md) | Done | Implement archive-first `apply`/`rollback`, `SKILL.md` Grill-Me wrapper, **plus deferred README branding (Nano Banana simple icon/headline at top + optional mid-page SVG)** | [pass](stages/03_brand-and-apply/check.md) (`21` unit tests, visual check, `verify_repo.py` pass) |
| [04_release](stages/04_release/CONTEXT.md) | Done | Finalize `README.md`, social preview guidance, and pre-push approval gate | [pass](stages/04_release/check.md) (`CI` wired, `verify .` + `verify_repo.py` pass) |

## Key Safety References

- Threat model & accepted risks: [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)
- Operations & recovery: [docs/RUNBOOK.md](docs/RUNBOOK.md)
- Blameless lessons log: [docs/LESSONS.md](docs/LESSONS.md)
- Attribution: [CREDITS.md](CREDITS.md)
