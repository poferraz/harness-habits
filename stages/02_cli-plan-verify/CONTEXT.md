# 02_cli-plan-verify — read-only `plan` and `verify` CLI

One job: implement the zero-dependency Python 3.11+ stdlib CLI in `tools/harness.py` with strictly read-only `plan` and `verify` commands and verify it with unit tests and a self-check.

## Inputs

- Reference (every run): `../../AGENTS.md`
- Reference (every run): `../../CONTEXT.md`
- Reference (every run): `../../docs/THREAT-MODEL.md`
- Payload source: `../../template/`

Do NOT load: mutating `apply`/`rollback` flows (Stage 3) or unrelated external repositories.

## Process

1. Implement `tools/harness.py` (Python 3.11+ stdlib only) with `plan` and `verify` subcommands separated from future mutating commands.
2. In `plan`, detect existing instruction/config files (including `.cursorrules`), check intra-target and incoming-vs-target case-folded collisions and symlink/structural conflicts, classify actions (`ADD`, `POINTER`, `APPEND`, `ARCHIVE`, `COLLISION`, `SKIP`), and emit numbered Grill-Me prompts without mutating the target.
3. In `verify`, enforce case-exact `AGENTS.md` (`<= 60` lines), required docs and active L2 `CONTEXT.md`, relative markdown/HTML asset link resolution, cold-start token estimate (`< 4,000` tokens), and path/key/env/Jinja hygiene with optional dated `check.md` output.
4. Add unit tests in `tests/test_harness.py` covering `plan` byte-identity, collisions, `verify` checks, and dogfood verification on `.`.

## Outputs

- `tools/harness.py`
- `tests/test_harness.py`
- `stages/02_cli-plan-verify/check.md`

## Check

Run `python3 -m unittest discover -s tests -v`, `python3 tools/harness.py verify .`, and `repo-factory`'s read-only `verify_repo.py`. Record the dated `pass` result in `check.md` before starting Stage 3.
