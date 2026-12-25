# 00_bootstrap — baseline safety and verified start

One job: establish the minimal safety perimeter and confirm the project starts cleanly before building features.

## Inputs

- Reference (every run): `../../AGENTS.md`
- Reference (every run): `../../CONTEXT.md`
- Reference (every run): `../../docs/THREAT-MODEL.md`

## Process

1. Confirm `.gitignore` covers env files, private keys, OS noise, and `_archive/`.
2. Fill in `<PROJECT_NAME>` placeholders in `AGENTS.md`, `CONTEXT.md`, and `docs/`.
3. Record the top 3 real risks (and any accepted trade-offs) in `docs/THREAT-MODEL.md`.
4. Commit the baseline with a short message explaining why.

## Outputs

- Clean baseline commit
- Dated result in [check.md](check.md)

## Check

Run the read-only verification command listed in `docs/RUNBOOK.md` and confirm all links resolve. Write `pass` (or `fail: <why>`) on line 1 of [check.md](check.md) with the date and observed output. Stop before starting stage `01`.
