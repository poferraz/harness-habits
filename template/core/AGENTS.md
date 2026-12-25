# <PROJECT_NAME>

<PROJECT_ONE_LINE_SUMMARY>

> Habits distilled from [ChiefGyk3D/Clouds-Against-Humanity](https://github.com/ChiefGyk3D/Clouds-Against-Humanity/blob/main/docs/wiki/Enterprise-Engineering-Habits.md) (`Apache-2.0`) and structured with [ICM](https://arxiv.org/abs/2603.16021) (`MIT`).

## Where Things Live

| Path | Role |
|---|---|
| [CONTEXT.md](CONTEXT.md) | Pipeline map, factory-vs-product rule, and stage status |
| [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) | Top 3 risks, mitigations, and explicitly accepted trade-offs |
| [docs/RUNBOOK.md](docs/RUNBOOK.md) | Bootstrap, verify, reset/rotate, and archive-first rollback |
| [docs/LESSONS.md](docs/LESSONS.md) | Blameless append-only lessons log |
| [stages/00_bootstrap/CONTEXT.md](stages/00_bootstrap/CONTEXT.md) | Active stage contract and `check.md` receipt |

## 10 Distilled Habits

1. **Everything is code & reviewed:** Keep configs and rules in Git with commits that say why.
2. **Separation of duties:** Keep read-only `plan`/`verify` separate from mutating `apply`.
3. **Least privilege:** Scope tokens, permissions, and agent context to the minimum needed.
4. **Default deny & archive-first:** Attach ignore/deny guards at Stage 0; archive replaced files to `_archive/` instead of deleting.
5. **Written threat model:** Keep top 3 risks and explicitly accepted trade-offs in `docs/THREAT-MODEL.md`.
6. **Numbered stage gates:** Grow in small numbered stages with explicit checks before moving on.
7. **Runbooks before needed:** Maintain bootstrap, verify, rotate, and rollback steps in `docs/RUNBOOK.md`.
8. **Blameless post-mortems:** Log real stumbles in `docs/LESSONS.md` (symptom -> cause -> guard).
9. **Verify, then record:** Confirm with a real command and log the date in `check.md`.
10. **Boring, open, replaceable tools:** Prefer plain Markdown, Git, and stdlib scripts over lock-in.

## Skills & Runtime Pointers

- Use 1-line runtime pointers (`CLAUDE.md` -> `@AGENTS.md`, `GEMINI.md` -> `@./AGENTS.md`). Do not duplicate rules across files.
- Keep always-on skills minimal (least privilege); load specialized drawer skills only when a task calls for them.
