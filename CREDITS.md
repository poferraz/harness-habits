# Credits & Attribution

`harness-habits` is a lightweight wrapper and distillation built on the foundational work of others. Primary credit for the engineering habits belongs to **Clouds Against Humanity**.

## 1. Primary Source — Enterprise Engineering Habits

- **Project:** [ChiefGyk3D/Clouds-Against-Humanity](https://github.com/ChiefGyk3D/Clouds-Against-Humanity)
- **Specific Document:** [`docs/wiki/Enterprise-Engineering-Habits.md`](https://github.com/ChiefGyk3D/Clouds-Against-Humanity/blob/main/docs/wiki/Enterprise-Engineering-Habits.md)
- **License:** Apache License 2.0 (with `NOTICE`)
- **What we draw from it:** All 10 core engineering habits distilled here in original wording — everything-is-code & review, separation of duties (checker ≠ changer), least privilege, default deny & protect before creation, written threat model with accepted risks, numbered stage gates, runbooks written before needed, blameless post-mortems, verify-then-record with dates, and defaulting to boring/open/replaceable tools — plus clean-room mechanical verification concepts (value-silent secret and `.env.example` placeholder checks, PNG metadata chunk allowlisting, Markdown `#anchor`/table integrity, and monotonic stage-gate verification).

No cloud infrastructure code (OpenTofu, Spacelift, Twingate modules) from `Clouds-Against-Humanity` is copied or redistributed in this repository; `harness-habits` distills the concepts into a lightweight, tool-agnostic agent harness.

## 2. Context Architecture — ICM (Interpretable Context Methodology)

- **Paper / Method:** Van Clief & McDermott, *Interpretable Context Methodology* (`arXiv:2603.16021`)
- **License:** MIT License
- **What we draw from it:** Five-layer context hierarchy (`AGENTS.md` L0 entry, L1 `CONTEXT.md`, L2 stage contracts, L3 factory references, L4 product artifacts), numbered stages, `check.md` stop gates, archive-first hygiene, one home per fact, and the cold-start walk test.

## 3. Repository Scaffolding & Open-Source Tooling

- **Repo Factory (`poferraz/repo-factory`, MIT):** 5-stage ICM pipeline conventions, `SKILL.md` flavor structure, and outside-judge verifier (`verify_repo.py`).
- **Copier** (`copier`, MIT): Deterministic template stamping and `.copier-answers.yml` updates.
- **Google `release-please`** (`googleapis/release-please`, Apache-2.0): Conventional Commits to SemVer tags and changelogs.
- **OpenSSF Scorecard** (`ossf/scorecard`, Apache-2.0): Automated repository security checks with `permissions: {}` and minimal job-scoped permissions.
- **Git Your Ship Together (`ChiefGyk3D/git-your-ship-together`, Apache-2.0 with `NOTICE`):** Conceptual patterns for SHA-pinned GitHub Actions workflows, Dependabot cooldown windows, and MITRE ATLAS / redaction-first PR and issue hygiene.
- **Git Bouncer (`ylove/git-bouncer` / `ChiefGyk3D/git-bouncer`, Apache-2.0 with `NOTICE`):** Clean-room conceptual inspiration for Unicode/default-ignorable path collision folding and untrusted-repo autorun inventory checks.
- **Department of Internal Arguments (`ChiefGyk3D/department-of-internal-arguments`, Apache-2.0 with `NOTICE`):** Clean-room conceptual distillation of orthogonal process roles, the 3-round review cap before fresh-agent surface simplification (`34%` fix-induced late findings), and revert-proof verification discipline.
- **Scrum Around and Find Out (`ChiefGyk3D/scrum-around-and-find-out`, Apache-2.0 with `NOTICE`):** Clean-room conceptual inspiration for non-echoing instruction-file prompt-smuggling scans (`PATH:LINE: CATEGORY [hash6]`), `Author != Reviewer` fresh-context rules, explicit `SELF-REVIEW` disclosure, deterministic script aggregation over LLM counting, and fail-closed hook JSON output.
- **FAFO (`ChiefGyk3D/FAFO`, Apache-2.0):** Clean-room conceptual inspiration for bounded, non-recursive strict JSON validation (`max_bytes`, `max_depth`, duplicate-key rejection, and non-finite constant rejection).
- **Cloudflare Security Audit Skill (`cloudflare/security-audit-skill`, MIT):** Clean-room conceptual inspiration for `Invariant` enforcement links, `UNVERIFIED:` external-control markers, assume-breach checks, and anti-obscurity threat-model rules.
- **Strategic Herding of IT Tasks (`ChiefGyk3D/Strategic-Herding-of-IT-Tasks`, Apache-2.0 with `NOTICE`):** Clean-room conceptual inspiration for concise beginner stage briefs, `Last tested` / 4-part runbooks with `Irreversible limits`, and `Not Verified / Residual Gaps` reporting.
- **Contributor Covenant 2.1** (CC BY 4.0): Code of Conduct baseline.

## 4. Interactive Confirmation Pattern

- **Frontier Grill Pattern (`grilling`):** Numbered decision-tree rounds with recommended defaults where a simple "yes" accepts the default before any destructive or multi-file change.
