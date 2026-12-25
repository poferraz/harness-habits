pass

# Stage 3 Check Receipt — 03_brand-and-apply

Date: 2026-12-25

| Date | Check / Command | Observed Result |
|---|---|---|
| 2026-12-25 | `python3 -m unittest discover -s tests -v` | `Ran 21 tests` (`20` passed, `1` skipped: case-insensitive local APFS cannot create dual-case intra-target entries) |
| 2026-12-25 | `python3 tools/harness.py verify .` | `pass: ICM walk test verified` (`AGENTS.md` = `30` lines, cold-start = `1,799` est. tokens, `55` links checked, `52` hygiene files scanned) |
| 2026-12-25 | `python3 -I <repo-factory>/_tools/verify_repo.py .` | `pass: repository verified` (`scanned=51 files`, `<picture>` + `swiss-proof` contrast `>= 4.5:1`) |
| 2026-12-25 | Visual inspection (`assets/harness-mark.png` & `assets/habit-loop.svg`) | Clean `swiss-proof` palette (`#FAFAFA` / `#121212` / `#C81E1E`), crisp top emblem above `<picture>`, clear `plan -> archive -> apply -> verify` loop with `rollback` return path |

## Notes

- Mutating `apply` validates collisions and requires explicit confirmation before creating `_archive/pre-harness-<ts>/`, copies replaced/appended files with SHA-256 verification and `manifest.json` before writing, and supports `--github-pack` and idempotent `.gitignore` appends.
- `rollback` validates `manifest.json` schema, path-traversal/symlink safety, and backup SHA-256 digests before restoring originals, removing newly created files/empty dirs, and preserving `_archive/`.
- Gate: Ready for Stage 4 (`04_release`).
