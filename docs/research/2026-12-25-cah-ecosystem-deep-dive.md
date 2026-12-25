# Deep Research Certificate: `Clouds-Against-Humanity` & ChiefGyk3D Ecosystem Audit

- **Date:** `2026-12-25`
- **Branch:** `research/cah-ecosystem-deep-dive` (read-only upstream audit; `main` untouched)
- **Method:** Semi-Formal Max Analytical Certificate (`make-prompt-better v4.5.3`, Mode 1 / Templates 3 & 5)
- **Security Attestation:** All 8 inspected external repositories were audited strictly read-only as untrusted data outside this workspace. Zero upstream scripts were executed, and zero upstream source code was copied.

---

## 1. Premises & Architectural Baseline

- **[P1] `harness-habits` Baseline ([AGENTS.md](../../AGENTS.md), [CONTEXT.md](../../CONTEXT.md), [tools/harness.py](../../tools/harness.py), [SKILL.md](../../SKILL.md)):**
  - Zero-dependency Python `3.11+` stdlib CLI (`1,704` lines in [tools/harness.py](../../tools/harness.py)) implementing read-only `plan` and `verify`, archive-first `apply` (`_archive/pre-harness-[ts]/` + SHA-256 `manifest.json`), and SHA-256 verified `rollback`.
  - Enforces ICM cold-start budgets: `AGENTS.md <= 60` lines (`40` lines in [template/core/AGENTS.md](../../template/core/AGENTS.md)), `L0 + L1 + active L2 < 4,000` tokens (`~1,030` tokens actual), exact-case relative Markdown/HTML asset links, case-fold/symlink collision blocking, and hygiene checks (local OS home paths, local file URIs, private key blocks, `.env*` files, unrendered template tokens).
- **[P2] Research Scope & Hard Constraints:**
  - Audit `ChiefGyk3D/Clouds-Against-Humanity` **beyond** the 10 headline prose habits in `docs/wiki/Enterprise-Engineering-Habits.md` (plus any sharp sub-rules compressed out during Stage 1 distillation).
  - Audit ChiefGyk3D's companion AI/DevSecOps ecosystem referenced in `docs/wiki/Start-Here-If-You-Are-New.md:104`, `README.md:217`, `.github/workflows/ci.yml`, and the maintainer's public repository index:
    1. `ChiefGyk3D/department-of-internal-arguments` (`Apache-2.0` + `NOTICE`)
    2. `ChiefGyk3D/scrum-around-and-find-out` (`Apache-2.0` + `NOTICE`)
    3. `ChiefGyk3D/Strategic-Herding-of-IT-Tasks` (`Apache-2.0` + `NOTICE`)
    4. `ChiefGyk3D/git-bouncer` (fork of `ylove/git-bouncer`, `Apache-2.0` + `NOTICE`)
    5. `ChiefGyk3D/FAFO` (`Apache-2.0`)
    6. `ChiefGyk3D/security-audit-skill` (fork of `cloudflare/security-audit-skill`, `MIT`)
    7. `ChiefGyk3D/git-your-ship-together` (`Apache-2.0` + `NOTICE`)
  - **Hard invariants:** Preserve zero third-party Python dependencies, keep `harness-habits` pure `MIT` via clean-room conceptual distillation + explicit attribution in [CREDITS.md](../../CREDITS.md) (zero `Apache-2.0` code or verbatim prose copied), and keep template cold-start tokens well below `4,000` (target `< 1,250`).
- **[P3] Epistemic & Scope Boundaries:**
  - Upstream repos were shallow-cloned (`--depth 1`) on `2026-12-25`; full multi-month git commit histories of companion repos were not replayed (`UNABLE TO TRACE: historical commit-by-commit evolution outside committed eval/lesson logs`).
  - Empirical measurements cited from `department-of-internal-arguments` and `scrum-around-and-find-out` reflect ChiefGyk3D's documented single-maintainer telemetry (`12` to `136` work items and `796` session transcripts), not controlled external multi-team randomized trials.

---

## 2. Ecosystem Map: How ChiefGyk3D's Repos Fit Together

Auditing the full ecosystem revealed that `Clouds-Against-Humanity` is only one piece of a tightly layered multi-agent engineering stack:

| Layer | Repository | License | Core Job | Relationship to `harness-habits` |
|---|---|---|---|---|
| **Reference Infra & Curriculum** | `Clouds-Against-Humanity` (CAH) | `Apache-2.0` + `NOTICE` | Zero-inbound-port IaC homelab + 200-page DevSecOps/GRC/ATLAS wiki + 22 Python/shell verification scripts + 27 guardrail test suites | Primary upstream inspiration for our 10 core habits ([CREDITS.md](../../CREDITS.md)); holds **15+ deterministic CLI/test/doc mechanisms** we have not yet distilled |
| **Roles, Packs & Evals** | `department-of-internal-arguments` (DoIA, `v0.4.0`) | `Apache-2.0` + `NOTICE` | 13 orthogonal process roles + 31 domain packs (`<= 3` per brief) + 52 evals + `mutation_check.py` / `review_verdict.py` | Empirical goldmine on **why static personas fail**, **why 34% of late review bugs are fix-induced**, **revert-proof testing**, and **anti-weakening rules** |
| **Multi-Agent Team Control Plane** | `scrum-around-and-find-out` (SAFO) | `Apache-2.0` + `NOTICE` | GitHub Projects v2 as code (`board.yaml`), measured routing across Claude/Codex/Copilot/Antigravity/Ollama (`agents.yaml`), `safo-instruction-scan`, fail-closed `safo-agy-hook` | Source of **zero-dep instruction-file prompt-injection scanning**, **Author != Reviewer fresh-context rules**, **Done Means Verified**, and **fail-closed Antigravity hook formatting** |
| **Portable Beginner/Team Harness** | `Strategic-Herding-of-IT-Tasks` (SHIT) | `Apache-2.0` + `NOTICE` | Zero-dep Python 3.11+ portable sister to SAFO (`~80` modules, SQLite task/lease/evidence DB, hash-chained audit log, `privacy-scan`, 39 hostile fixtures, 36 revert proofs) | **Closest direct cousin to `harness-habits`.** Validates our niche: SHIT uses a heavy SQLite/30-command lifecycle and refuses brownfield overwrites; `harness-habits` wins on 1-file ICM simplicity + archive-first brownfield `apply`/`rollback` |
| **Untrusted-Repo Door Check** | `git-bouncer` (`ylove/git-bouncer`) | `Apache-2.0` + `NOTICE` | Host ID check (confusable/typosquat/ownerId) + sandboxed pat-down (APFS/NTFS Unicode folding, dual symlink escape, IDE/agent auto-run traps, invisible Unicode prompt smuggling) | Exposes **4 concrete bypasses/blind spots** we can close directly inside `harness.py plan` and `verify` with ~150 lines of clean-room stdlib Python |
| **Live Agent Observability** | `FAFO` | `Apache-2.0` | Read-only daemon + TUI tracking 13 live agent failure modes (`stuck`, `runaway`, `orphan sleep`, `dead cpu-no-tool-calls`, `quota`, `no-issue`) | Separate runtime concern, plus a clean **bounded non-recursive JSON parser** pattern (`MAX_DEPTH`, `MAX_NODES`, no `NaN`) for `rollback` `manifest.json` |
| **Verified Security Audit Skill** | `security-audit-skill` (`cloudflare`) | `MIT` | Multi-phase security audit skill with mechanical `file:line` validators, `parent != worker` checks, and `confirmed`/`needs_validation`/`rejected` verdicts | `MIT`-compatible source for **testable `Invariants (file + symbol)`** and **`Not wanted` scope bounds** in [docs/THREAT-MODEL.md](../THREAT-MODEL.md) |
| **Reusable Hardened CI Fleet** | `git-your-ship-together` (GYST) | `Apache-2.0` + `NOTICE` | 24 SHA-pinned reusable workflows, 7-day Dependabot cooldown, `threat-model.yml` AI-surface drift check, expiring `risk-register.yaml`, single `CI green` gate | Exposes immediate supply-chain gaps in [template/github-pack/.github/workflows/scorecard.yml](../../template/github-pack/.github/workflows/scorecard.yml) and [.github/workflows/ci.yml](../../.github/workflows/ci.yml) |

---

## 3. Evidence Traces (`[T1]`–`[T12]`)

### `[T1]` `plan` -> `apply` TOCTOU & Post-Install `rollback` Drift (`Clouds-Against-Humanity`)

1. **Upstream Evidence:**
   - `Clouds-Against-Humanity/docs/wiki/Plans-State-Drift-and-Recovery-Part-1-Reading-Plans-and-State.md:107-109, 151-170, 209-221` and `Part-2:26-72`: Saved plans bind `apply` to the exact state reviewed (`"What was reviewed is what runs"`) and fail closed as stale if target files changed; when post-apply drift exists, operators explicitly choose **Revert**, **Accept**, or **Pause & Ask** instead of silently clobbering manual edits.
   - `Clouds-Against-Humanity/scripts/cost_raise.py:118-190` and `tests/test_cost_check_phases_hostile.py:345-436`: Re-verifies SHA-256 digests immediately before mutation and writes via sibling `tempfile.mkstemp(dir=path.parent)` + `os.fsync` + `os.replace`.
2. **Gap in `harness-habits` ([P1]):**
   - In [SKILL.md](../../SKILL.md) (`lines 24-36`) and [tools/harness.py](../../tools/harness.py) (`lines 1235-1370`), `plan` runs first, the agent waits for human Grill-Me confirmation, and then `apply --yes` recomputes a brand-new plan without checking if target files changed in between, writing directly via non-atomic `write_bytes()`.
   - Even bigger UX hazard: in [tools/harness.py](../../tools/harness.py) (`lines 1317-1330, 1487-1511`), `manifest.json` records pre-install backup hashes, **not** `written_sha256` of files created/updated by `apply`. If a builder installs `harness-habits`, spends two hours editing `AGENTS.md` and `docs/THREAT-MODEL.md`, and runs `rollback`, **`rollback` silently deletes/overwrites their two hours of work!**
3. **Adaptation & Cost:** Emit `plan_digest` in `plan`, add optional `--expect-plan [digest]` + `atomic_write_bytes()` on `apply`, and store `written_sha256` in `manifest.json` so `rollback` refuses (or archives post-install edits unless `--force` is passed) when post-apply drift is detected. **Cold-start cost: `+0` tokens** (`~55` LOC stdlib).
4. **Disposition:** `VERIFIED — HIGH-VALUE FIT`

---

### `[T2]` Untrusted-Repo "Pat-Down" & Instruction-File Prompt-Injection Scan (`git-bouncer` + `SAFO`)

1. **Upstream Evidence:**
   - `git-bouncer/sandbox/scanner/paths.js:18-20` & `docs/checks.md:14, 22-25`: Standard `.lower()` misses APFS/NTFS Unicode collisions like `.vſcode` (`U+017F` Long S -> `s`), `U+212A` Kelvin `K`, NFD vs NFC accents, HFS+ `Default_Ignorable_Code_Point` stripping, `.git` lookalikes (`GIT~1`), and dual physical-POSIX vs lexical-Windows `..` symlink resolution (`clone.js:185-256`).
   - `git-bouncer/sandbox/scanner/checks/autorun.js:363-597` & `content.js:105-349`: Detects silent folder-open/agent execution traps (`.vscode/tasks.json` `"runOn": "folderOpen"`, `.devcontainer/devcontainer.json` `initializeCommand`/host mounts, `.claude/settings*.json` `hooks`/`apiKeyHelper`/`LD_PRELOAD`/`ANTHROPIC_BASE_URL`, `.cursor/hooks.json`, `.agents/hooks.json`, `.mcp.json`, Git LFS pointer cloaking) plus Trojan Source bidi (`U+202A..202E`, `U+2066..2069`), LLM invisible Unicode Tag smuggling (`U+E0000..E007F`), and Variation-Selector smuggling (`U+E0100..E01EF`, `U+FE00..FE0F`).
   - `scrum-around-and-find-out/src/safo/instrscan.py:35-299` & `docs/instruction-scan.md:1-71`: Zero-dep Python stdlib pre-load scanner over `AGENTS.md`, `CLAUDE*.md`, `GEMINI.md`, `.cursorrules`, `.windsurfrules`, `.claude/**`, `.cursor/rules/**`, `.github/copilot-instructions.md` that strips 17 Unicode default-ignorable ranges before checking concealment, HTML-comment directives, shell-pipe, exfiltration, and guard-disabling directives — emitting only `PATH:LINE: CATEGORY [hash6]` without echoing attacker text.
2. **Gap in `harness-habits` ([P1]):**
   - [docs/THREAT-MODEL.md](../THREAT-MODEL.md) (`Risk #3`) notes that when an AI agent runs [SKILL.md](../../SKILL.md) over an untrusted target repo, `plan` relies on a prose warning not to obey target files, uses ASCII/standard `.lower()` for case-folding ([tools/harness.py](../../tools/harness.py) `lines 154, 165`), and does not warn the user about hidden Unicode prompt smuggling or silent IDE/agent auto-run hooks inside the target repo.
3. **Adaptation & Cost:** Clean-room stdlib upgrade (`unicodedata`, `json`, `re`) in [tools/harness.py](../../tools/harness.py): (a) APFS/NTFS Unicode + default-ignorable path collision folding, (b) `plan` untrusted-repo security advisories for silent IDE/MCP/hook autoruns, and (c) `plan` + `verify` non-echoing scan of instruction files for bidi, Unicode Tag/Variation smuggling, and hidden prompt-injection directives. **Cold-start cost: `+0` tokens** (`~150` LOC stdlib).
4. **Disposition:** `VERIFIED — HIGH-VALUE FIT`

---

### `[T3]` Value-Silent Secret/ID Scanning, `.env.example` Audit, PNG Metadata & Strict JSON (`CAH` + `SHIT` + `FAFO`)

1. **Upstream Evidence:**
   - `Clouds-Against-Humanity/scripts/identifier_check.py:43-162, 209-239, 270-284` & `Strategic-Herding-of-IT-Tasks/docs/privacy-scan.md:17-41`: Scans for token prefixes (`ghp_`, `github_pat_`, `sk-`, `AKIA`/`ASIA`, `AIza`, `xox[baprs]-`) and cloud account ARNs/IDs (allowing synthetic `123456789012`/`example`), decodes UTF-16 BOM files so UTF-16 redirects cannot hide leaks, supports an external `0600` `--deny-file` + self-pruning reason-required allowlist (`tests/test_no_shared_temp_paths.py:105-139`), fails closed if `0` files were scanned or a file exceeds `MAX_BYTES`, and **never prints matched values**.
   - `Clouds-Against-Humanity/scripts/secret_rule.py:36-73` & `tests/test_tfvars_example.py:209-243`: Verifies `.env.example` credential keys (`*_KEY`, `*_TOKEN`, `*_SECRET`, `*_PASSWORD`) hold empty or synthetic placeholder values rather than real copied tokens.
   - `Clouds-Against-Humanity/scripts/strip_png_metadata.py:33-114`: 60-line pure stdlib (`struct` + `zlib`) PNG chunk allowlist check (`IHDR, PLTE, tRNS, IDAT, IEND, gAMA, cHRM, sRGB`) rejecting `tEXt`/`iTXt`/`eXIf`/`tIME`/`iCCP` author/device/prompt leaks.
   - `Clouds-Against-Humanity/scripts/cost_check.py:217-245` & `FAFO/src/fafo/jsonsafe.py:12-80`: Strict JSON loader rejecting duplicate keys (`object_pairs_hook`), `NaN`/`Infinity`, `> 1 MiB` files, and deep nesting (`RecursionError`).
2. **Gap in `harness-habits` ([P1]):**
   - [tools/harness.py](../../tools/harness.py) (`lines 801-833, 903-906, 1399`) exempts `.env.example` by name without checking if real secrets were left inside, ignores `.png` metadata chunks, lacks token-prefix & UTF-16 BOM scanning, has no reason-required hygiene allowlist escape hatch, and uses raw `json.loads()` on `_archive/.../manifest.json`.
   - Also, [SKILL.md](../../SKILL.md) and [docs/RUNBOOK.md](../RUNBOOK.md) invoke `python3 tools/harness.py` without `-I` (Python isolated mode, `Clouds-Against-Humanity/docs/wiki/CI-Tests-and-Cost-Gate.md:181`), leaving `PYTHONPATH` open when run inside untrusted directories.
3. **Adaptation & Cost:** All five checks are pure Python 3.11+ stdlib enhancements inside [tools/harness.py](../../tools/harness.py) (`verify` and `rollback`) + adding `python3 -I` to [SKILL.md](../../SKILL.md), [docs/RUNBOOK.md](../RUNBOOK.md), and [.github/workflows/ci.yml](../../.github/workflows/ci.yml). **Cold-start cost: `+0` tokens** (`~160` LOC stdlib total).
4. **Disposition:** `VERIFIED — HIGH-VALUE FIT`

---

### `[T4]` Markdown `#anchor` Verification, GFM Table Integrity & ICM Graph Bijection (`Clouds-Against-Humanity`)

1. **Upstream Evidence:**
   - `Clouds-Against-Humanity/tests/test_markdown_anchors.py:18-65`: Verifies in-page `[x](#slug)` and cross-file `[x](rel.md#slug)` heading fragments using GitHub's `-1`/`-2` duplicate-heading slug rules.
   - `Clouds-Against-Humanity/tests/test_wiki_accessibility.py:38-43, 89-111`: Masks inline code spans with `"code"` (instead of `""`) so literal pipes inside backticks don't corrupt table parsing, validates GFM table header-vs-separator column counts, and rejects empty link targets `[label]()`.
   - `Clouds-Against-Humanity/scripts/gen_wiki_nav.py:378-381` & `scripts/cost_check.py:1995-2085`: Bijection check (catching **orphan** files on disk missing from the index) + monotonic stage ordering (`done -> active -> planned`) so later stages cannot pass ahead of unfinished earlier stages.
2. **Gap in `harness-habits` ([P1]):**
   - [tools/harness.py](../../tools/harness.py) (`lines 782-799, 933-944`) strips `#fragment` and skips `#anchor` and empty `[label]()` links, performs no GFM table column check, allows orphan `stages/NN_*/CONTEXT.md` folders unlinked from root `CONTEXT.md`, and accepts an undated 1-word `pass` `check.md` even if an earlier stage has not passed!
3. **Adaptation & Cost:** ~100 LOC in `run_verify()` ([tools/harness.py](../../tools/harness.py)) adding `#anchor` resolution, GFM table column checks, orphan-stage detection against `CONTEXT.md`, monotonic stage-gate order, and ISO `YYYY-MM-DD` date presence on `pass` receipts. **Cold-start cost: `+0` tokens**.
4. **Disposition:** `VERIFIED — HIGH-VALUE FIT`

---

### `[T5]` Empirical Persona, Review-Loop & Multi-Agent Measurements (`DoIA` + `SAFO` + `security-audit-skill`)

1. **Upstream Evidence:**
   - **Static Personas Hurt Attribution; Process Roles + On-Demand Packs Work (`department-of-internal-arguments/docs/what-and-why.md:3-31`, `evals/pilot-2026-10.md:17-35`):** Replacing 12 static ChatGPT personas with orthogonal process roles (`implementer` != `reviewer` != `adversarial-reviewer`) + `<= 3` domain packs raised first-time review approval from **29% (`7/24`) to 100% (`8/8`)** and cut rule slips from **9% (`12/136`) to `1/12`**.
   - **34% of Late Findings Are Fix-Induced & `T1` Vacuous Tests Lead by 5x (`packs/review-protocol/PACK.md:7-12`, `packs/implementer-self-check/PACK.md:24-39`):** Across 22 review rounds (103 findings), **98% (`43/44`)** of Round 2+ defects came from 12 recurring classes, **34% (`15/44`) were introduced by the previous round's fix**, and **`T1` Weak/Vacuous Tests (`122` items)** outnumbered every other bug class by nearly 5x!
   - **Revert-Proofs & Cross-Model Adversarial Review (`DoIA/evals/pilot-2026-10.md:28, 33`; `SAFO/agents.yaml:489`; `SAFO/docs/review-loop.md:14-18, 41-68`; `security-audit-skill/README.md:139-193`):**
     - Standard Sonnet reviewers missed **3 of 3** security flaws caught by a fresh Codex adversarial pass.
     - Single-pass security audit recall measured at **~50%** across repeated runs (`cloudflare/security-audit-skill`).
     - Reverting the fix in a scratch copy proved whether new tests actually failed for the right reason (catching vacuous tests).
     - Capping review loops at **3–5 rounds** and handing Round 4 to a **fresh agent tasked with removing surface** (*"A guard you do not write cannot be bypassed in the next round"*, `implementer-self-check/PACK.md:16`) killed 34/41 retry failure modes in one invariant.
   - **Model-Specific Telemetry (`SAFO/docs/lessons.md:125-241`, `docs/measurements.md:17-28`):**
     - *"Code does the grouping and counting; the model writes prose"* (12B local model triaged 114 issues at \$0, but miscounted/misspelled IDs when asked to aggregate).
     - 4 of 4 Copilot-authored PRs needed fixes -> restricted to PR diff second-opinion (`lite`), never author/gate.
     - Opus generated **39% of output tokens from 14% of messages (`3.7x` Sonnet, `32x` Haiku)** -> gated behind explicit human approval.
     - Antigravity CLI `1.5.31` hooks **failed open** on non-zero exit/timeout -> `safo-agy-hook` exits `0` with strict camelCase JSON `{"decision": "deny", "reason": "..."}` (`SAFO/docs/antigravity-hooks.md:9-27`).
2. **Comparison Against `harness-habits` ([P1]):**
   - Validated: `harness-habits` **already** avoids bloated persona files and keeps skills in an on-demand Guided Drawer (`template/core/AGENTS.md:30-33`)!
   - Missing high-leverage habits: **Anti-Weakening Rule** (banning `--no-verify`, `|| true`, `continue-on-error`, skipped tests to get green), **Revert-Proof Test Rule**, **Author != Reviewer (`SELF-REVIEW` label when single-agent)**, and **3-Round Cap -> Fresh Agent Surface Simplification**.
3. **Adaptation & Cost:** Do **not** bundle DoIA's 13-role/31-pack prompt generator (`REJECT` — `+15,000+` token bloat). Distill the 3-bullet verification discipline into `template/core/stages/00_bootstrap/CONTEXT.md` (`+~55` cold-start tokens) and add the 3-round simplification rule + multi-agent routing notes to [docs/RUNBOOK.md](../RUNBOOK.md) (or an opt-in `--team-pack` with **`+0` default cold-start tokens**).
4. **Disposition:** `VERIFIED — HIGH-VALUE FIT (distilled rules) / OPT-IN PACK (team playbook)`

---

### `[T6]` Epistemic Honesty Gates: `"Not Verified"`, `UNVERIFIED:` Controls & `VERIFY:` Plan Tags (`CAH` + `security-audit-skill`)

1. **Upstream Evidence:**
   - **Mandatory `"Not verified"` line (`Clouds-Against-Humanity/docs/wiki/Trace-One-Change-End-to-End.md:67, 104-124`):** Every PR and change receipt declares what green tests did *not* prove (*"That sentence is a gate: it tells the reviewer what green does not prove"*), and flags PRs that co-modify both a rule and its guard test for slower human review.
   - **End-state over exit-code-0 + dated external facts (`Enterprise-Engineering-Habits.md:73-79`, `Lessons-Learned.md:9-21`):** *"'The command exited 0' and 'the thing works' are different claims"* (`SAFO/docs/done-means-verified.md:3-31`: *"Observed through the maintainer's path, this turn"*).
   - **Code-visible mitigation rule (`Clouds-Against-Humanity/docs/threat-model/README.md:9-11`):** Off-repo dashboard settings (branch protection, cloud IAM, billing alerts) cannot be verified from a clone and must be marked `UNVERIFIED:` until checked, never "Mitigated."
   - **Inline `VERIFY:` tags in agent stage plans (`Clouds-Against-Humanity/docs/superpowers/plans/2026-10-12-edge-dmz-handoff.md:13`):** Marks unconfirmed API/SDK assumptions so coding agents check current official docs before writing code.
2. **Gap in `harness-habits` ([P1]):**
   - `write_check_receipt()` ([tools/harness.py](../../tools/harness.py) `lines 999-1025`), `stages/*/check.md`, and `PULL_REQUEST_TEMPLATE.md` record what passed, **never** what remains `Not Verified` or whether existing tests were modified alongside code.
3. **Adaptation & Cost:** Add a required `Not Verified / Residual Gaps` field to `check.md` templates and `PULL_REQUEST_TEMPLATE.md` (`+0` cold-start tokens), add the 1-line `UNVERIFIED:` external-control rule to `template/core/docs/THREAT-MODEL.md` (`+0` cold-start tokens), and add `VERIFY:` tag guidance to `stages/00_bootstrap/CONTEXT.md` (`+~20` tokens).
4. **Disposition:** `VERIFIED — HIGH-VALUE FIT`

---

### `[T7]` Stage `CONTEXT.md` Upgrades: 5-Line Briefs, Spend/Quota Ceiling & Session Handovers (`CAH` + `SHIT`)

1. **Upstream Evidence:**
   - **5-Line Beginner Task Brief (`Strategic-Herding-of-IT-Tasks/docs/getting-started.md:36-65`):** `Goal / Files / Done / Do not touch / Report` — minimal structure non-technical builders actually fill out accurately.
   - **Dropped "Costed" Half of Habit #6 (`Clouds-Against-Humanity/docs/wiki/Enterprise-Engineering-Habits.md:49-55`):** Stage 0 discovers failures at `$0` before any paid service runs; every stage declares its spend/quota ceiling up front.
   - **Session Handover Note (`Clouds-Against-Humanity/docs/wiki/Working-in-a-Company-Tickets-Change-On-Call-and-Documentation.md:152-172, 327-338`):** Records **`Tried & ruled out`**, **`Watch for`**, and **`Do not do`** across pauses so the next session doesn't burn tokens repeating dead ends, paired with **`"I can" != "I may"`** under Least Privilege.
2. **Gap in `harness-habits` ([P1]):**
   - `template/core/stages/00_bootstrap/CONTEXT.md` has `One Job / Inputs / Outputs / Check`, omitting `Do Not Touch`, `Cost / Paid-API Ceiling ($0 default)`, and an optional pause `Handover` block.
3. **Adaptation & Cost:** Add `Do Not Touch`, `Cost / Quota Ceiling: $0 local-only unless approved`, and an optional 3-bullet `Handover (When Pausing)` comment/section to `template/core/stages/00_bootstrap/CONTEXT.md`. **Cold-start cost: `+~60` tokens** (`~1,090 / 4,000` total).
4. **Disposition:** `VERIFIED — HIGH-VALUE FIT`

---

### `[T8]` Actionable `THREAT-MODEL.md` & 2am `RUNBOOK.md` Anatomy (`CAH` + `security-audit-skill` + `GYST`)

1. **Upstream Evidence:**
   - **Threat Model (`CAH/docs/wiki/Plan-for-Failure-Blast-Radius-and-Assuming-Breach.md:86-93`, `Attack-Surface-List-Shrink-Measure.md:88-95`, `security-audit-skill/skills/security-audit/THREAT-MODEL.md:38-105`, `GYST/BASELINE.md:317-335`):**
     - Three assume-breach questions per token/component (*What can it reach? How will I know? How do I recover — and have I tested it?*).
     - Anti-obscurity rule (hidden URLs / non-default ports are never security mitigations).
     - Concrete `Invariant (enforcing file / check)` + `Review-By Date` on accepted risks so "temporary" trade-offs expire instead of rotting.
   - **2am Runbook (`CAH/docs/wiki/Working-in-a-Company...:106-127, 174-215`, `Enterprise-Engineering-Habits.md:57-63`):**
     - `Last tested: [YYYY-MM-DD or UNTESTED]` (*"A runbook never tested is a guess"*).
     - 4-part step (`Run` / `Expect` / `If not` / `Undo`).
     - Rollback `Trigger` + **`Irreversible limits`** (migrations, published packages, external webhooks, rotated keys that `git revert` cannot undo).
2. **Adaptation & Cost:** Both files live in `docs/` (**L3 reference layer = `+0` cold-start tokens**!). Adding ~8 crisp lines across `template/core/docs/THREAT-MODEL.md` and `template/core/docs/RUNBOOK.md` makes them dramatically more useful for non-technical builders at zero cold-start budget cost.
3. **Disposition:** `VERIFIED — HIGH-VALUE FIT`

---

### `[T9]` GitHub-Pack, CI Supply-Chain & Always-Red Check Guardrails (`CAH` + `GYST`)

1. **Upstream Evidence:**
   - `git-your-ship-together/README.md:185-280`, `BASELINE.md:34-55, 166-208`, `.github/dependabot.yml:11-17`, `.github/workflows/threat-model.yml:17-37`:
     - Top-level `permissions: {}` + job-scoped `contents: read`, `persist-credentials: false`, `timeout-minutes: 10`, PR `concurrency` cancelation, and **full 40-char commit SHA pins (`# vX.Y.Z`)** on every Action.
     - **`cooldown: default-days: 7`** + `groups:` in `dependabot.yml` (catches compromised upstream releases pulled within days while still delivering security advisories immediately).
     - AI-surface PR drift check (`threat-model: updated | n/a - [reason]` whenever `AGENTS.md`, `SKILL.md`, `template/**`, or `tools/**` change) + MITRE ATLAS high-scrutiny review on instruction files and newly added package names (`AML.T0080`, `AML.T0060`).
     - Screenshot redaction rule (`CAH/docs/wiki/Screenshots-Policy.md:18-77`: synthetic data, crop URL bars/terminal usernames, solid boxes — **never blur**) and redaction-first Issue Forms (`CAH/.github/ISSUE_TEMPLATE/config.yml`, `render: text`).
   - **Red-Check Hygiene (`CAH/docs/wiki/Lessons-Learned.md:96-110`):** *"A check that can only fail is worse than no check."*
2. **Direct Defect Found in `harness-habits` ([P1]):**
   - Both [.github/workflows/ci.yml](../../.github/workflows/ci.yml) (`lines 15-17`) and [template/github-pack/.github/workflows/scorecard.yml](../../template/github-pack/.github/workflows/scorecard.yml) (`lines 23, 27`) use mutable tags (`actions/checkout@v4`, `actions/setup-python@v5`, `ossf/scorecard-action@v2.4.0`), which OpenSSF Scorecard's own `Pinned-Dependencies` check penalizes!
   - Furthermore, `--github-pack` installs `scorecard.yml` without warning in Grill-Me prompt #3 that `ossf/scorecard-action` fails on **private GitHub repositories** — violating CAH's red-check rule for private-repo users!
3. **Adaptation & Cost:** Pin SHAs, add `persist-credentials: false`, `timeout-minutes`, `python3 -I`, 7-day Dependabot cooldown, public-repo note on `--github-pack` Scorecard, and Issue/PR template redaction + ATLAS high-scrutiny checkboxes. **Cold-start cost: `+0` tokens**.
4. **Disposition:** `VERIFIED — HIGH-VALUE FIT`

---

### `[T10]` Guardrail Meta-Testing: AST Read-Only Proof, Non-Vacuity Floors & Anti-ReDoS (`CAH` + `SHIT`)

1. **Upstream Evidence:**
   - `Clouds-Against-Humanity/tests/test_identifier_check.py:137-146, 303-342` & `tests/test_lesson_guards.py:451-470`: Every scanner regex has `>= 1` red fixture (`test_every_rule_has_a_red_fixture`), every file-walk check asserts a minimum scanned-file floor (`require`), secrets in tests are assembled at runtime so `tests/` itself is scanned without exclusion, and every regex passes a `time.process_time()` CPU-ratio benchmark on 20,000-char pathological inputs (`<= 25x` baseline).
   - `Strategic-Herding-of-IT-Tasks/docs/hostile-fixtures.md:40-48`: Mechanical tests proving read-only commands never open files for writing or spawn subprocesses, plus documented revert-proof tables (`M01..M36`).
2. **Empirical Check on [tools/harness.py](../../tools/harness.py):**
   - Benchmarked `tools/harness.py:678` inline-backtick regex on unclosed `n=5000` single/double/staircase backtick strings using `python3 -I` `time.process_time()`: observed `0.04–0.31 ms` (currently safe), confirming a permanent CPU-ratio unit test in [tests/test_harness.py](../../tests/test_harness.py) will prevent future ReDoS regressions as new hygiene/instruction-scan regexes are added.
3. **Adaptation & Cost:** Add ~60 lines of meta-tests to [tests/test_harness.py](../../tests/test_harness.py) (non-vacuity floor on `verify .`, per-rule red fixtures, read-only `plan`/`verify` monkeypatch/AST guard, and CPU-ratio regex benchmark). **Cold-start cost: `+0` tokens**.
4. **Disposition:** `VERIFIED — HIGH-VALUE FIT`

---

### `[T11]` Direct Cousin Comparison: `Strategic-Herding-of-IT-Tasks` (SHIT) vs. `harness-habits`

1. **Upstream Evidence (`Strategic-Herding-of-IT-Tasks/README.md:1-53`, `docs/getting-started.md:25-68`, `docs/how-it-works.md:1-85`):**
   - ChiefGyk3D built `SHIT` to bring DoIA roles/packs and SAFO task discipline to coworkers new to AI assistants using Python 3.11+ stdlib.
   - However, `SHIT` grew to **~80 Python modules**, a **local SQLite database** (`store.py`) with task leases and hash-chained JSONL logs, multi-directory exported `.claude/.codex/.agents/.github` prompt trees, and **`shit assets export` refuses to overwrite existing brownfield files** ("merge by hand").
2. **Strategic Takeaway for `harness-habits`:**
   - `harness-habits` occupies a **sharper, cleaner architectural niche** than `SHIT`: a **single-file stdlib engine**, **plain-Markdown ICM folder orchestration (zero SQLite DB)**, **hard `< 4,000`-token cold-start verification**, and **archive-first brownfield installation with SHA-256 rollback**.
   - **Boundary Rule:** Never import `SHIT`'s SQLite state engine, lease queues, or multi-client role generator into `harness-habits`; only distill its lightweight 5-line stage brief, `SELF-REVIEW` disclosure, `--deny-file` privacy scan, and hostile-fixture testing rigor.
3. **Disposition:** `VERIFIED — STRATEGIC BOUNDARY CONFIRMED`

---

### `[T12]` Explicit Rejects (Cloud, Curriculum, Daemon & Heavy Orchestration Bloat)

To protect `harness-habits`'s 60-second setup and `< 4,000` cold-start token invariant, the following upstream components are **explicitly rejected**:

- **Cloud IaC Cost Engine (`CAH/scripts/cost_check.py`, `2,386` LOC), OpenTofu Golden-Address Checker (`plan_noop_check.py`), Spacelift Rego Policies (`.spacelift/`), & Live 65,535-Port Scanner (`zero_ports_check.py`):** Cloud/HCL/provider-specific; general primitives (`strict_json`, stage monotonicity, atomic writes) are already extracted in `[T1]`, `[T3]`, `[T4]`.
- **OWASP Threat Dragon Geometry Solver (`threat_dragon_layout.py`) & 700-Line MITRE JSON Catalogs:** Violates Habit #5 (one-page threat model).
- **200-Page Wiki/Diagram/Metrics Generators (`gen_wiki_nav.py`, `render_diagrams.py`, `gen_repo_metrics.py`, `test_american_english.py`):** Curriculum-specific; requires Chromium/matplotlib or breaks non-US repos.
- **DoIA 13-Role x 31-Pack Prompt Generator, SAFO GitHub Projects v2 GraphQL Engine (`board.yaml` + `PyYAML`), SHIT SQLite Lifecycle Store, & FAFO Process Daemon/TUI:** Add `+15,000+` prompt tokens, background daemons, or third-party dependencies. Link them in [CREDITS.md](../../CREDITS.md) / `README.md` as companion power-user tools instead.

---

## 4. Licensing & Clean-Room Attribution Rules

| Upstream Repo | License | `NOTICE`? | Rule for `harness-habits` (`MIT`) |
|---|---|---|---|
| `Clouds-Against-Humanity` | `Apache-2.0` | Yes | Clean-room conceptual distillation only; zero code/prose copied; primary credit in [CREDITS.md](../../CREDITS.md) |
| `department-of-internal-arguments` | `Apache-2.0` | Yes | Clean-room conceptual distillation of empirical lessons only; credit in [CREDITS.md](../../CREDITS.md) |
| `scrum-around-and-find-out` | `Apache-2.0` | Yes | Clean-room re-implementation of instruction-scan concepts; zero regex/code copying; credit in [CREDITS.md](../../CREDITS.md) |
| `Strategic-Herding-of-IT-Tasks` | `Apache-2.0` | Yes | Clean-room conceptual distillation only; credit in [CREDITS.md](../../CREDITS.md) |
| `git-bouncer` (`ylove/git-bouncer`) | `Apache-2.0` | Yes | Clean-room Python stdlib implementation of Unicode path folding & config inventory; credit Yitz Jordan + ChiefGyk3D fork in [CREDITS.md](../../CREDITS.md) |
| `FAFO` | `Apache-2.0` | No | Standard bounded-JSON defensive coding written fresh; credit if cited |
| `security-audit-skill` (`cloudflare`) | `MIT` | No | `MIT`-compatible; credit `cloudflare/security-audit-skill` in [CREDITS.md](../../CREDITS.md) if threat-model invariant fields are adopted |
| `git-your-ship-together` | `Apache-2.0` | Yes | Standard GitHub Actions YAML fields (`cooldown`, SHA pins, `persist-credentials`); credit GYST in [CREDITS.md](../../CREDITS.md) |

---

## 5. Formal Conclusion & Ranked Next-Action Roadmap (`v0.2.0` Candidates)

- **Overall Verdict:** **YES — High-leverage, zero-dependency upgrades exist across `Clouds-Against-Humanity` and ChiefGyk3D's companion repos (`[T1]`–`[T10]`)**, while heavy role generators, SQLite task stores, and GraphQL project boards should stay strictly separate (`[T11]`, `[T12]`).
- **Cold-Start Budget Impact:** **8 of the 10 high-value upgrades add `+0` cold-start tokens** (living in [tools/harness.py](../../tools/harness.py), [tests/test_harness.py](../../tests/test_harness.py), L3 `docs/` templates, and `template/github-pack/`). The optional L0/L2 stage-template sharpenings (`[T5]`, `[T6]`, `[T7]`) add only **`~+135` tokens total**, keeping template cold-start at **`~1,165 / 4,000` tokens** (`29%` of budget).

### Candidate Implementation Bundles (For Human Selection Before Any Code Edits)

1. **Bundle A — Safe Lifecycle & Untrusted-Repo "Pat-Down" (`[T1]`, `[T2]`, `+0` cold-start tokens):**
   - `plan_digest` / `--expect-plan` TOCTOU protection, atomic temp-file writes, and `written_sha256` drift protection on `rollback` (preventing rollback from wiping post-install user edits).
   - APFS/NTFS Unicode + default-ignorable path collision folding, `plan` warnings for silent IDE/MCP/hook autoruns, and non-echoing instruction-file prompt-smuggling checks (Trojan Source bidi, Unicode Tag/Variation smuggling, hidden HTML directives).
   - Enforce `python3 -I` isolated mode across docs/CI.
2. **Bundle B — Deeper `verify` Mechanical Checks (`[T3]`, `[T4]`, `[T10]`, `+0` cold-start tokens):**
   - Value-silent token-prefix/cloud-ID hygiene + UTF-16 BOM decoding + `.env.example` placeholder validation + optional `--deny-file` & reason-required allowlist.
   - Zero-dep stdlib PNG metadata chunk check (`IHDR/IDAT/...` allowlist) and strict JSON loader (`manifest.json` + tracked `.json`).
   - Markdown `#heading-anchor` verification, GFM table column integrity, orphan-stage detection, monotonic stage order, dated `pass` receipts, and meta-tests (read-only proof, non-vacuity floors, CPU-ratio anti-ReDoS).
3. **Bundle C — Epistemic & Template Sharpening (`[T5]`, `[T6]`, `[T7]`, `[T8]`, `~+135` cold-start tokens):**
   - Mandatory **`Not Verified / Residual Gaps`** line in `check.md` receipts & PR template.
   - `UNVERIFIED:` external-control rule, 3 assume-breach questions, anti-obscurity rule, `Invariant`, and `Review-By Date` in `template/core/docs/THREAT-MODEL.md`.
   - `Last tested`, `Run/Expect/If not/Undo`, and rollback `Trigger + Irreversible limits` in `template/core/docs/RUNBOOK.md`.
   - 5-line stage contract (`Do Not Touch`, `$0` default `Cost / Quota Ceiling`, `VERIFY:` doc-check tag, Anti-Weakening/Revert-Proof checks, and optional pause `Handover` note) in `template/core/stages/00_bootstrap/CONTEXT.md`.
4. **Bundle D — Supply-Chain `github-pack` & Repo CI Hardening (`[T9]`, `+0` cold-start tokens):**
   - 40-char SHA action pins (`# vX.Y.Z`), `permissions: {}`, `persist-credentials: false`, `timeout-minutes`, 7-day Dependabot cooldown, public-repo warning on Scorecard in Grill-Me prompt #3, ATLAS high-scrutiny diff/screenshot PR checkboxes, and redaction-first GitHub Issue Forms.
5. **Optional Companion Doc (`[T5]`, `+0` default cold-start tokens):**
   - Opt-in `docs/MULTI-AGENT-PLAYBOOK.md` (or `--team-pack`) distilling DoIA + SAFO's measured rules (`Author != Reviewer` fresh context, `SELF-REVIEW` label, 3-round review cap -> fresh-agent surface simplification, *"Code counts, model writes prose"*, and fail-closed hook notes).

---

## Traceability Self-Check

- Every conclusion claim and candidate bundle cites verified `[T1]`–`[T12]` traces grounded in `[P1]`–`[P3]`.
- All user-named targets (`Clouds-Against-Humanity`, `department-of-internal-arguments`, `scrum-around-and-find-out`, plus 5 additional ChiefGyk3D sibling repositories) were audited and mapped with explicit licensing boundaries.
