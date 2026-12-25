# Lessons Learned

Blameless append-only log (Habit #8). Record each real stumble in 3 lines: **Symptom -> Root Cause -> Guard Added**.

## 2026-12-25 — Stage 0: Standalone Distillation vs. Forking

- **Symptom:** Initial voice memo assumed we should fork `Clouds-Against-Humanity` and combine it directly with ICM templates.
- **Root Cause:** The upstream repo contains full OpenTofu, Spacelift, and Twingate infrastructure stacks plus Apache-2.0 `NOTICE` obligations that create heavy baggage for a tiny, tool-agnostic agent harness.
- **Guard Added:** Keep `harness-habits` as a clean standalone MIT repo and place explicit primary attribution to `ChiefGyk3D/Clouds-Against-Humanity` at the top of `AGENTS.md`, `CONTEXT.md`, `CREDITS.md`, and the repo tagline.

## 2026-12-25 — Stage 0: Destructive Reset vs. Archive-First Safety

- **Symptom:** Early install idea proposed warning users and deleting existing files during environment reset.
- **Root Cause:** Direct deletion violates ICM's archive-first rule and Habit #2/#4 (separation of duties & fail-safe defaults); a single missed prompt or case-folded collision on macOS (`CONTEXT.md` vs `context.md`) can wipe irreplaceable project rules.
- **Guard Added:** Documented in [THREAT-MODEL.md](THREAT-MODEL.md): `plan` (read-only) and `apply` (mutating) must be strictly separated, and `apply` will quarantine replaced files into `_archive/pre-harness-<ts>/` with a rollback manifest rather than hard-deleting by default.
