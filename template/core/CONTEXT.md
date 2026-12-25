# CONTEXT — <PROJECT_NAME>

## Origin

Engineering habits come from [ChiefGyk3D/Clouds-Against-Humanity](https://github.com/ChiefGyk3D/Clouds-Against-Humanity/blob/main/docs/wiki/Enterprise-Engineering-Habits.md) (`Apache-2.0`); folder-as-orchestration comes from ICM (`arXiv:2603.16021`, `MIT`).

## Context Rules

- **Factory vs. Product:** Keep stable rules, templates, and docs separate from per-run outputs.
- **One home per fact:** Link to the canonical file instead of copying content across docs.
- **Thin loads:** Load `AGENTS.md`, this file, and only the active stage's `CONTEXT.md` plus listed inputs (`< 8,000` tokens per step).

## Stage Map

| Stage | Status | One Job | Check Gate |
|---|---|---|---|
| [00_bootstrap](stages/00_bootstrap/CONTEXT.md) | Active | Baseline safety, ignore rules, threat model, and first verified commit | Dated `pass` in `check.md` |
| `01_<next-stage>` | Planned | Replace with the first real deliverable stage | Define explicit check before starting |
