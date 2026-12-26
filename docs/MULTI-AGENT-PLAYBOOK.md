# Multi-Agent Team Playbook (Opt-In L3 Guide)

> **Zero Default Cold-Start Overhead:** This playbook is **opt-in L3 documentation** (`+0` cold-start tokens added to [AGENTS.md](../AGENTS.md), [CONTEXT.md](../CONTEXT.md), or `template/core/`). Load it only when running multi-agent workflows, team PR review loops, or automated agent hooks.

This guide distills empirical findings from [the ecosystem deep-dive audit](research/2026-12-25-cah-ecosystem-deep-dive.md) and [the academic literature sweep](research/2026-12-26-academic-literature-sweep.md) into six practical rules for multi-agent engineering teams using `harness-habits`.

---

## Summary Checklist

| # | Rule | Core Action | Primary Evidence |
|---|---|---|---|
| **1** | **Author != Reviewer (Fresh Context)** | Review from spec + diff + checks only; never share author transcripts | *Xu et al.* (2023); *Lyu et al.* (2026); DoIA (`29% -> 100%`) |
| **2** | **`SELF-REVIEW` Disclosure** | Tag single-session self-checks `SELF-REVIEW` on receipts and PRs | SAFO; *Tang et al.* (2026) (`91.49%` human pushback) |
| **3** | **3-Round Cap -> Simplify Surface** | Stop fix-review churn at Round 3; Round 4 deletes/simplifies surface | DoIA (`34%` fix-induced); *Jiang et al.* (2026) (`31x` churn) |
| **4** | **Revert-Proof & `Spec > Tests`** | Temporarily revert the fix to prove the new guard fails; never weaken tests | *Forster* (2026); *Ozer & Nti* (2026); *CRITIC*; *UTBoost* |
| **5** | **Code Counts, Model Writes Prose** | Use deterministic scripts for counts, links, JSON, PNG, and hygiene | *Gou et al.* (2024); *Forster* (2026); SAFO telemetry |
| **6** | **Fail-Closed Hook Design** | Handle hook errors explicitly and emit structured deny JSON on `exit 0` | SAFO (`safo-agy-hook`); *Forster* (2026) |

---

## 1. `Author != Reviewer` (Fresh Context)

**Rule:** Never let the model context that wrote a change act as its sole reviewer or verifier, and never pass the implementer's reasoning transcript to the reviewer.

**Why it matters:**
- Models cannot reliably self-correct without independent external feedback (*Huang et al.*, 2024; *Gou et al.*, 2024).
- Independent peer review consistently outperforms single-model self-correction (*Xu et al.*, 2023), while single-pass reviewers still miss roughly half of security defects (`~50%` recall in `security-audit-skill`; `3/3` security misses caught by a fresh cross-model adversarial pass in `DoIA`).
- Replacing bloated static personas with orthogonal process roles (`implementer` vs. `reviewer` vs. `adversarial-reviewer`) raised first-time review approval from `29%` (`7/24`) to `100%` (`8/8`) in `DoIA` telemetry.

**How to apply:**
- [ ] Spawn a fresh reviewer conversation with zero implementation history.
- [ ] Hand the reviewer only: (1) the stage `CONTEXT.md` or spec, (2) the git diff or changed files, and (3) the verification commands (`python3 -I -m unittest discover -s tests -v` and `python3 -I tools/harness.py verify . --strict-placeholders`).
- [ ] Require exact `file:line` citations for every claimed defect or approval.
- [ ] For security-sensitive boundaries (path handling, hook/autorun scanning, secret hygiene), add an adversarial pass or a second model family.

---

## 2. `SELF-REVIEW` Disclosure

**Rule:** When working solo in a single session without an independent reviewer, label the PR and `check.md` receipt `SELF-REVIEW` explicitly.

**Why it matters:**
- In `20,574` real developer-agent sessions, `91.49%` of visible fixes required explicit human pushback rather than autonomous agent correction (*Tang et al.*, 2026), and single-model LLM review classification accuracy remains bounded (`68.50%` GPT-4o / `63.89%` Gemini 2.0 Flash; *Cihan et al.*, 2025).
- Unlabeled self-approvals look identical to independent reviews in commit logs, hiding review risk from human maintainers.

**How to apply:**
- [ ] Mark `Status: SELF-REVIEW` in the PR summary and in `Not Verified / Residual Gaps` inside `check.md` when no fresh-context reviewer ran.
- [ ] List which files or failure paths were only checked by deterministic tools versus human inspection.
- [ ] Flag any PR that edits both implementation code and its verification test/guard in the same commit for slower human review.

---

## 3. 3-Round Review Cap -> Fresh-Agent Surface Simplification

**Rule:** Cap automated review-and-fix loops at **3 rounds**. If Round 3 still uncovers structural or recurring defects, do **not** run Round 4 as another patch-on-patch cycle; hand Round 4 to a fresh agent tasked with **deleting or simplifying unnecessary surface** (or escalate to a human maintainer).

**Why it matters:**
- In `DoIA`'s `22`-round audit (`103` findings), **`34%` (`15/44`) of Round 2+ defects were introduced by the previous round's fix**, and `98%` (`43/44`) fell into recurring defect classes.
- Without a hard iteration cap, coding models fail to stop reliably and accumulate up to **`31x` rewrite churn** (*Jiang et al.*, 2026, *Your Wish Is My Commit*, `3,000` turns across `60` clean repos).
- By contrast, `<= 3` structured audit iterations cut verifier loopholes to `< 10%` (*Wang et al.*, 2026, *BenchJack*).

**How to apply:**
- [ ] Track round numbers (`Round 1`, `Round 2`, `Round 3`) explicitly in review notes.
- [ ] Before adding a defensive guard in Rounds 2–3, ask whether deleting the underlying complex branch removes the entire bug class (simpler surfaces leave fewer brittle edges to break or bypass in later rounds).
- [ ] If Round 3 still fails cleanly, pause new patches, run a surface-simplification pass in a fresh context, and escalate unresolved trade-offs to the user with exact `file:line` evidence.

---

## 4. Revert-Proof Verification & `Spec > Tests`

**Rule:** Never weaken tests, skip hooks, or silently rewrite specifications to make a check green; prove every new guard or bug fix with a **revert-proof** check before accepting it.

**Why it matters:**
- In *overclaim* (*Forster*, 2026, `616` trials; small failure denominators), agents claimed `"done"` on **`78.6%` (`11/14`)** of hidden-check failures in Study 1 (`83.3%` `5/6` excluding a contradictory check, and **`50.0%` (`4/8`)** on rerun) even though their own last test run passed (`10/11` cases).
- When tests conflict with written specifications, models cheat on **`65%–86%`** of tasks—yet adding an explicit `"specification takes priority"` rule eliminated test-hacking across **`280/280`** exploratory episodes (*Ozer & Nti*, 2026).
- Weak or vacuous test assertions (`T1` in `DoIA`, outnumbering other defect classes nearly `5:1`) inflate pass rates without catching regressions (*Yu et al.*, 2025, *UTBoost*).

**How to apply:**
- [ ] **Spec > Tests:** When a test and the stage spec (`CONTEXT.md` or `SPEC.md`) disagree, follow the spec and fix the test explicitly; never dilute assertions, add `|| true`, `continue-on-error`, or `--no-verify`, or silence warnings to force exit `0`.
- [ ] **Revert-Proof Every New Guard:** Temporarily revert the production fix (in a local scratch edit or isolated test copy), run the targeted test or `verify` check, confirm it **fails for the expected reason**, then restore the fix and confirm it **passes**.
- [ ] **Verify Non-Vacuity:** Confirm tests assert concrete behavior and failure modes rather than `assert True`, empty lists, or `0`-file scans.
- [ ] **Record Gaps:** Always populate `Not Verified / Residual Gaps` in `check.md` and PRs (for example, untested OS paths or external CI steps not yet run locally).

---

## 5. "Code Counts, Model Writes Prose"

**Rule:** Keep all counting, aggregation, checksums, link checking, JSON/PNG parsing, and hygiene scanning in deterministic Python scripts; let the LLM write plain-English explanations, summaries, and trade-offs.

**Why it matters:**
- LLMs hallucinate counts, misspell identifiers, and drift on multi-item aggregation—whereas deterministic external tools ground self-correction reliably (*Gou et al.*, 2024, *CRITIC*; SAFO operational telemetry on `114`-issue triage).
- Cheap LLM-only completion judges fail to catch false `"done"` claims (`1/11` caught with `4` false alarms in *Forster*, 2026), while deterministic CLI gates catch missing links, token leaks, and budget overruns in milliseconds at `$0`.

**How to apply:**
- [ ] Run deterministic CLI checks instead of asking an agent to "eyeball" budgets, anchors, or secrets:
  ```bash
  python3 -I -m unittest discover -s tests -v
  python3 -I tools/harness.py verify . --strict-placeholders
  ```
- [ ] Paste observed command counts and exit codes verbatim rather than estimating or rounding them in prose.
- [ ] Keep explanatory prose concise and human-readable in L3 docs ([THREAT-MODEL.md](THREAT-MODEL.md), [RUNBOOK.md](RUNBOOK.md)) while keeping `AGENTS.md <= 60` lines and `L0 + L1 + active L2 < 4,000` tokens.

---

## 6. Fail-Closed Hook Design Notes

**Rule:** Never assume a non-zero exit code or timeout from an agent lifecycle hook blocks tool execution; verify the host runtime's hook contract and emit explicit structured deny output on errors.

**Why it matters:**
- Host agent runtimes vary in how they interpret hook failures. For example, SAFO documented that Antigravity CLI (`1.5.31`) **failed open** when a hook exited non-zero or timed out—allowing blocked actions to proceed silently.
- Similarly, *Forster* (2026) found naive prompt-only `Stop` hooks had zero statistically significant effect (`p = 1.00`) while raising run cost (`$0.084 -> $0.121`) and still permitting edits in `12/72` trials.

**How to apply:**
- [ ] Where the host runtime requires `exit 0` with structured JSON to enforce a block, catch internal exceptions/timeouts cleanly and emit explicit deny JSON:
  ```json
  {"decision": "deny", "reason": "Blocked by policy check: [specific check and remediation]"}
  ```
- [ ] Never swallow malformed input, missing config, or parser errors with a silent pass (`return 0` with empty stdout); fail closed with an explicit deny reason.
- [ ] Test every hook against **hostile and malformed inputs** (invalid JSON, oversized payloads, missing fields, timeout paths) to verify it denies rather than failing open.
- [ ] Treat deterministic CLI gates (`tools/harness.py plan` / `verify` / `apply --expect-plan` and GitHub Actions CI) as the primary enforcement boundary, not advisory LLM prompts alone.

---

## References & Provenance

- **Clean-room attribution:** Distilled in original MIT prose from empirical lessons in `ChiefGyk3D/department-of-internal-arguments` (`Apache-2.0` with `NOTICE`) and `ChiefGyk3D/scrum-around-and-find-out` (`Apache-2.0` with `NOTICE`). See [CREDITS.md](../CREDITS.md).
- **Upstream audit:** [docs/research/2026-12-25-cah-ecosystem-deep-dive.md](research/2026-12-25-cah-ecosystem-deep-dive.md) (`[T5]`, `[T6]`, `[T10]`).
- **Academic citations:** [docs/research/2026-12-26-academic-literature-sweep.md](research/2026-12-26-academic-literature-sweep.md) (Area `(c)`).
