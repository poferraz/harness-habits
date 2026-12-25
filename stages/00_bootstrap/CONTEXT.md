# 00_bootstrap — scaffold repo and establish attribution + safety perimeter

One job: stamp the `harness-habits` repository via `repo-factory` and lay down Stage 0 attribution, threat model, runbook, lessons log, and thin ICM routing files before writing any template or installer code.

## Inputs

- Working (this run): `repo-spec.yml` in the `repo-factory` run directory (`flavor: agent-skill`)
- Reference (every run): `CREDITS.md` (upstream source list)

Do NOT load: application code (none exists yet) or unrelated repos.

## Process

1. Stamp the repository with `uvx copier copy` and initialize Git on `main`.
2. Update `AGENTS.md` (`<= 60` lines) and verify `CLAUDE.md` / `GEMINI.md` remain 1-line pointers.
3. Add `CONTEXT.md` giving primary credit to `ChiefGyk3D/Clouds-Against-Humanity`, plus `CREDITS.md`, `docs/THREAT-MODEL.md`, `docs/RUNBOOK.md`, and `docs/LESSONS.md`.
4. Ensure `.gitignore` enforces default-deny for `.env*`, `*.pem`, `*.key`, and `_archive/`.
5. Record the deferred Stage 3 README branding note (Nano Banana simple icon/headline at top + optional mid-page SVG) in `CONTEXT.md` without generating images yet.

## Outputs

- Stamped repository files + `.copier-answers.yml`
- `AGENTS.md`, `CONTEXT.md`, `CREDITS.md`
- `docs/THREAT-MODEL.md`, `docs/RUNBOOK.md`, `docs/LESSONS.md`
- `stages/00_bootstrap/check.md`

## Check

Run line-count check (`AGENTS.md <= 60` lines), relative markdown link check, hygiene scan (no absolute local paths, local file URIs, or unrendered Jinja markers), and `repo-factory`'s read-only `verify_repo.py`. Write dated results to `check.md` with first line `pass` (or `fail: <why>`). Stop for human review before Stage 1.
