# 04_release — finalize README, CI checks, docs, and pre-push gate

One job: polish release documentation, wire automated CLI tests and self-verification into CI, finalize stage receipts, and prepare the pre-push GitHub creation commands without pushing.

## Inputs

- Reference (every run): `../../AGENTS.md`
- Reference (every run): `../../CONTEXT.md`
- Reference (every run): `../../CREDITS.md`
- Reference (every run): `../../docs/THREAT-MODEL.md`

Do NOT load: external repositories or remote push automation (must stop before `gh repo create` / `git push`).

## Process

1. Polish `README.md` with prominent `ChiefGyk3D/Clouds-Against-Humanity` and ICM attribution, 60-second CLI + Agent Skill quickstart, safety/archive-first overview, and doc links while keeping top mark, `<picture>` banners, and mid-page habit-loop SVG intact.
2. Wire `python3 -m unittest discover -s tests -v` and `python3 tools/harness.py verify .` into `.github/workflows/ci.yml`.
3. Update `docs/RUNBOOK.md`, `AGENTS.md` (`<= 60` lines), and `CONTEXT.md` (`Done` statuses across Stages 00–04).
4. Record the final Stage 4 check receipt in `check.md`, commit cleanly on `main`, confirm `git status` is clean, and stop before remote repo creation or push.

## Outputs

- `README.md`, `.github/workflows/ci.yml`, `docs/RUNBOOK.md`, `AGENTS.md`, `CONTEXT.md`
- `stages/04_release/check.md`

## Check

Run `python3 -m unittest discover -s tests -v`, `python3 tools/harness.py verify .`, `wc -l AGENTS.md CONTEXT.md`, and `repo-factory`'s read-only `verify_repo.py`. Record the dated `pass` receipt in `check.md` and stop for explicit user push approval.
