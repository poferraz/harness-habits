# Threat Model — <PROJECT_NAME>

Keep this to one page (Habit #5). An unwritten trade-off looks like an oversight.

## Rules for Honest Threat Models

- **External controls (`UNVERIFIED:`):** Off-repo dashboard settings (branch protection, cloud IAM, billing alerts) must be marked `UNVERIFIED:` until checked directly — never write "Mitigated".
- **Assume breach (per token or component):** Answer three questions: *What can it reach? How will I know? How do I recover — and have I tested it?*
- **No security by obscurity:** Hidden URLs, non-default ports, or unlisted paths are never security mitigations.

## Assets Worth Protecting

1. <ASSET_1 — e.g., production data or user files>
2. <ASSET_2 — e.g., API tokens, env files, signing keys>
3. <ASSET_3 — e.g., repository integrity / automation safety>

## Top 3 Risks

| # | Risk | Mitigation | Invariant (Enforcing File / Check) | Accepted Trade-Off & Why | Review-By |
|---|---|---|---|---|---|
| 1 | <RISK_1> | <STOP_OR_UNVERIFIED_1> | <INVARIANT_1> | <ACCEPTED_1 or "None"> | <REVIEW_BY_1 or "N/A"> |
| 2 | <RISK_2> | <STOP_OR_UNVERIFIED_2> | <INVARIANT_2> | <ACCEPTED_2 or "None"> | <REVIEW_BY_2 or "N/A"> |
| 3 | <RISK_3> | <STOP_OR_UNVERIFIED_3> | <INVARIANT_3> | <ACCEPTED_3 or "None"> | <REVIEW_BY_3 or "N/A"> |

## Revisit Triggers

Update this table before adding external APIs, elevated permissions, destructive commands, or new data stores, or when any `Review-By` date arrives.
