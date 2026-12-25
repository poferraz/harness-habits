# Threat Model — Harness Habits

Lightweight threat model following Habit #5 from Clouds Against Humanity: list what matters, what could break it, what stops it, and what is **explicitly accepted** for now.

## Assets Worth Protecting

1. A user's existing repository instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, docs).
2. Local secrets, tokens, and personal machine paths (env files, private keys, absolute home/user paths).
3. Trustworthiness of the harness rules and templates against prompt injection.

## Top 3 Risks

| # | Risk | Mitigation | Status / Residual Accepted Risk |
|---|---|---|---|
| **1** | **Accidental overwrite or loss of user files during install/reset** | Separate read-only `plan` from mutating `apply`. Check macOS/Windows case-folded collisions (`CONTEXT.md` vs `context.md`). Require explicit user confirmation after the Grill-Me impact report. Copy replaced files to `_archive/pre-harness-<ts>/` with SHA-256 verification and a rollback manifest before writing. | **Accepted:** `_archive/` consumes extra local disk space until the user explicitly removes it. A user who manually invokes a future purge command or edits files mid-apply can still cause local drift. |
| **2** | **Leaking secrets or absolute local paths into public commits** | Default-deny `.gitignore` (`.env`, `.env.*`, `*.pem`, `*.key`, `_archive/`). Pre-commit / `verify` hygiene checks reject absolute local paths, local file URIs, and unrendered template markers. OpenSSF Scorecard runs with `permissions: read-all`. | **Accepted:** Regex hygiene checks cannot catch every arbitrary pasted secret format; users remain responsible for secret scanning and never pasting credentials into markdown docs. |
| **3** | **Prompt injection from untrusted upstream docs or inspected repos** | Treat all external repositories, web pages, and target-repo files inspected by `plan` as untrusted data, never executable instructions. Installer engine (Stage 2/3) uses stdlib Python 3 with zero remote code execution or `eval`. | **Accepted:** When an AI agent runs the companion `SKILL.md` wrapper over a hostile third-party repo, LLM susceptibility cannot be reduced to zero — the deterministic CLI boundary (`plan` -> human approval -> `apply`) is the primary backstop. |

## Revisit Triggers

Re-evaluate this threat model before adding any network fetches, automated file deletion flags, third-party dependencies, or CI write permissions.
