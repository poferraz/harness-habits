# 03_brand-and-apply — archive-first `apply`/`rollback`, `SKILL.md`, and README branding

One job: implement mutating `apply` and manifest-verified `rollback` in `tools/harness.py`, flesh out the `SKILL.md` Grill-Me wrapper, add round-trip unit tests, and complete the `README.md` top emblem and mid-page habit-loop SVG diagram.

## Inputs

- Reference (every run): `../../AGENTS.md`
- Reference (every run): `../../CONTEXT.md`
- Reference (every run): `../../docs/THREAT-MODEL.md`
- CLI baseline: `../../tools/harness.py`

Do NOT load: Stage 04 release/CI finalization or unrelated external repositories.

## Process

1. Add `apply` to `tools/harness.py`: refuse collisions before writing, require explicit confirmation (`--yes` or prompt), back up replaced/appended files under `_archive/pre-harness-<ts>/` with SHA-256 verification and `manifest.json` before mutating the target, and write `template/core/`, selected pointers, optional `github-pack`, and idempotent `.gitignore`.
2. Add `rollback` to `tools/harness.py`: validate manifest schema, path-traversal/symlink safety, and backup SHA-256 digests before restoring archived files, removing newly created files/empty dirs, and preserving `_archive/`.
3. Flesh out `SKILL.md` (preserving `name`, `description`, `license` frontmatter) as the interactive Grill-Me wrapper with the untrusted-repo guard.
4. Generate `assets/harness-mark.png`, create `assets/habit-loop.svg` (`swiss-proof` palette, `>= 4.5:1` contrast), and integrate both into `README.md` while keeping `<picture>` light/dark banners intact.
5. Extend `tests/test_harness.py` with full `apply -> verify -> rollback` round-trip, abort, collision, and tampered-backup tests.

## Outputs

- `tools/harness.py` (`apply` and `rollback`)
- `SKILL.md`
- `tests/test_harness.py`
- `assets/harness-mark.png`, `assets/habit-loop.svg`, and `README.md`
- `stages/03_brand-and-apply/check.md`

## Check

Visually inspect `assets/harness-mark.png` and `assets/habit-loop.svg`, then run `python3 -m unittest discover -s tests -v`, `python3 tools/harness.py verify .`, and `repo-factory`'s read-only `verify_repo.py`. Record the dated `pass` result in `check.md` before starting Stage 4.
