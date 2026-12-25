# 01_template — distill the 10 habits and ICM primitives into `template/`

One job: build the ultra-lightweight, copy-ready `template/` payload installed into user repositories, plus the append-safe `.gitignore` snippet and opt-in GitHub hardening pack.

## Inputs

- Reference (every run): `../../CONTEXT.md`
- Reference (every run): `../../CREDITS.md`
- Reference (every run): `../../docs/THREAT-MODEL.md`

Do NOT load: unrelated external repositories or installer code (Stage 2/3).

## Process

1. Create `template/core/` with strictly 7 core files covering the 10 distilled Enterprise Engineering Habits and ICM L0–L2 structure.
2. Create `template/snippets/gitignore-default-deny.txt` as an idempotent default-deny block.
3. Create `template/github-pack/` (4 opt-in files aligned with `repo-factory`) using static placeholders — no Jinja or workflow expression markers.
4. Keep every relative link self-contained inside `template/core/` and keep cold-start context under 4,000 tokens.

## Outputs

- `template/core/` (7 core files)
- `template/snippets/gitignore-default-deny.txt`
- `template/github-pack/` (4 opt-in files)
- `stages/01_template/check.md`

## Check

Run the automated cold-start walk test (`template/core/` <= 7 files, `AGENTS.md` <= 60 lines, cold-start estimate < 4,000 tokens, all 10 habits present, 0 broken relative links) plus `repo-factory`'s read-only `verify_repo.py`. Write dated results to `check.md` starting with `pass`. Stop for human review before Stage 2.
