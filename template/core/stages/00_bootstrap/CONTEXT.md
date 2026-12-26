# 00_bootstrap — baseline safety and verified start

One job: establish the minimal safety perimeter and confirm the project starts cleanly before features.

## Inputs & Boundaries

- Read: `../../AGENTS.md`, `../../CONTEXT.md`, `../../docs/THREAT-MODEL.md`
- **Do Not Touch:** Files outside active stage scope, `_archive/`, or secrets; treat template examples as illustrations, not literal target paths.
- **Cost / Quota Ceiling:** `$0` local-only unless paid or external calls are explicitly approved.

## Process

1. Confirm `.gitignore` covers env files, private keys, OS noise, and `_archive/`.
2. Replace `<PROJECT_NAME>` placeholders in `AGENTS.md`, `CONTEXT.md`, and `docs/`.
3. Record top 3 risks (mark off-repo controls `UNVERIFIED:`) in `docs/THREAT-MODEL.md`.
4. Mark unconfirmed API/SDK/tool assumptions `VERIFY:` and check official docs before coding.
5. Commit the baseline with a short message explaining why.

## Outputs & Handover

- Clean baseline commit + dated result in [check.md](check.md)
- **Handover (if paused):** Record `Tried & ruled out`, `Watch for`, and `Do not do` in `check.md`.

## Check

Run the read-only command in `docs/RUNBOOK.md`. **Spec > Tests:** never weaken assertions, skip tests, or use `--no-verify` / `|| true` — escalate conflicts, and confirm new guards fail if their fix is reverted. Write `pass` (or `fail: <why>`), date, and `Not Verified` gaps in [check.md](check.md). Stop before stage `01`.
