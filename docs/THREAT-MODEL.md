# Threat Model — Harness Habits

Lightweight threat model following Habit #5 from Clouds Against Humanity: list what matters, what could break it, what stops it, and what is **explicitly accepted** for now.

## Rules for Honest Threat Models

- **External controls (`UNVERIFIED:`):** Off-repo dashboard settings (branch protection, Actions PR-creation permission, billing alerts) must be marked `UNVERIFIED:` until checked directly — never write "Mitigated".
- **Assume breach (per token or component):** Answer three questions: *What can it reach? How will I know? How do I recover — and have I tested it?*
- **No security by obscurity:** Hidden URLs, non-default ports, or unlisted paths are never security mitigations.

## Assets Worth Protecting

1. A user's existing repository instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, docs).
2. Local secrets, tokens, and personal machine paths (env files, private keys, absolute home/user paths).
3. Trustworthiness of the harness rules and templates against prompt injection.

## Top 3 Risks

| # | Risk | Mitigation | Invariant (Enforcing File / Check) | Status / Residual Accepted Risk | Review-By |
|---|---|---|---|---|---|
| **1** | **Accidental overwrite, TOCTOU drift, or loss of user files during install/rollback** | Separate read-only `plan` from mutating `apply`. Bind `apply --expect-plan <digest>` to the reviewed `plan_digest`. Check Unicode/default-ignorable collisions and `.git` lookalikes. Write atomically via same-dir `fsync` + `os.replace`. Record pre/post SHA-256 hashes in `manifest.json`; `rollback` refuses on post-apply drift unless `--force` archives edits into `_archive/pre-rollback-<ts>/`. | `tools/harness.py` (`build_plan`, `handle_apply`, `handle_rollback`); `tests/test_harness.py` (`TestApplyAndRollbackCommands`, `TestBundleASafeLifecycleAndPatDown`) | **Accepted:** `_archive/` consumes extra local disk space until the user explicitly removes it. Manual edits mid-write on a shared filesystem remain outside POSIX atomic-replace guarantees. | `2027-03-26` |
| **2** | **Leaking secrets, metadata, or absolute local paths into public commits** | Default-deny `.gitignore` (`.env`, `.env.*`, `*.pem`, `*.key`, `_archive/`). Read-only `verify` runs value-silent token/ARN/UTF-16 scanning, `.env.example` placeholder audit, PNG metadata chunk allowlist checks, bounded strict JSON parsing, and optional `--deny-file` / `--allowlist`. Workflows use top-level `permissions: {}` with minimal job-scoped permissions, 40-char SHA action pins, `persist-credentials: false`, and 7-day Dependabot cooldown. `UNVERIFIED:` off-repo GitHub settings (branch protection on `main` and Actions PR-creation permission) are tracked separately. | `tools/harness.py` (`find_hygiene_issues`, `run_verify`); `.github/workflows/*.yml`; `.github/dependabot.yml`; `tests/test_harness.py` (`TestBundleDSupplyChainHardening`, `TestBundleBVerifyChecks`) | **Accepted:** Pattern checks cannot catch every arbitrary pasted secret format; users remain responsible for secret scanning and never pasting credentials into markdown docs. | `2027-03-26` |
| **3** | **Prompt injection or silent autorun execution from untrusted upstream docs or inspected repos** | Treat all external repositories, web pages, and target-repo files inspected by `plan` as untrusted data, never executable instructions. `plan` surfaces `Security Advisories (HIGH-SIGNAL)` for workspace autorun configs (`.vscode/tasks.json`, `.devcontainer/`, `.claude/settings*.json`, `.git/hooks/`). `plan` and `verify` run a non-echoing (`PATH:LINE: CATEGORY [hash6]`) prompt-smuggling scan over instruction files. CLI uses Python `3.11+` stdlib in isolated mode (`python3 -I`) with zero remote execution or `eval`. | `tools/harness.py` (autorun inventory & smuggling scan); `SKILL.md` Untrusted-Repo Guard; `tests/test_harness.py` (`TestBundleASafeLifecycleAndPatDown`) | **Accepted:** When an AI agent runs the companion `SKILL.md` wrapper over a hostile third-party repo, LLM susceptibility cannot be reduced to zero — the deterministic CLI boundary (`plan` -> human approval -> `apply --expect-plan`) is the primary backstop. | `2027-03-26` |

## Revisit Triggers

Re-evaluate this threat model before adding any network fetches, automated file deletion flags, third-party dependencies, or CI write permissions, or when any `Review-By` date arrives.
