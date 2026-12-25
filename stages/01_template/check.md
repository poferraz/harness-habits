pass

# Stage 1 Check Receipt — 01_template

Date: 2026-12-25

| Date | Check / Command | Observed Result |
|---|---|---|
| 2026-12-25 | `template/core/` file count | `7` files (cap `<= 7`) |
| 2026-12-25 | `AGENTS.md` line counts | Root = `30` lines, `template/core/AGENTS.md` = `33` lines (cap `<= 60`) |
| 2026-12-25 | Cold-start token estimate (`AGENTS.md` + `CONTEXT.md` + `stages/00_bootstrap/CONTEXT.md`) | `4,119` chars, `1,030` est. tokens (cap `< 4,000`) |
| 2026-12-25 | Habits 1..10 coverage in `template/core/AGENTS.md` | All 10 present (`missing=[]`) |
| 2026-12-25 | Relative link walk test | `template/core`: `9` checked, `broken=0`; root + Stage 1: `17` checked, `broken=0` |
| 2026-12-25 | `python3 -I <repo-factory>/_tools/verify_repo.py .` | `pass: repository verified` (`scanned=43 files`) |

## Notes

- Zero Jinja or workflow expression markers used anywhere inside `template/`.
- `template/github-pack/` is opt-in (4 files) and points to `poferraz/repo-factory` for full Copier/branding/`release-please`/SEO scaffolding.
- Gate: Waiting for human review before starting `02_cli-plan-verify`.
