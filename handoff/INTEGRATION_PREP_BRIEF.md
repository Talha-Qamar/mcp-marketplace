# Integration prep: brief for Muhammad (while A v1.2, B v8.3 and C train)

Do this **after** you finish and push the hand-written set (`final1/handwritten-a`). None of it needs the new
weights. Use A v1 and B v8.2 as they are, and a stub for Model C. When the new weights land, only weight
paths and pins change. Read `handoff/HANDBOOK_ALIGNMENT.md` first: these tasks earn Form 5 testing (20) and
traceability (15), and Form 4 demo, testing and code-quality marks.

Setup: `git fetch && git checkout -b final1/integration origin/final1/models-abc`. Push there. Talha merges it.
Check `lsof -iTCP:8701,8703,8765` before running tests: old analyzer processes left running break them.

## Tasks (in this order)
1. **Clean-clone check (Form 4, code buildable without its author).** In a fresh folder, clone and follow
   `README.md` only: `npm install`, `npm run seed`, the venvs, the weights download, `npm start`, one scan.
   Every step that fails or isn't written down becomes a README fix. Record the result in `eval/TEST_CASES.md`.
2. **Test-case table, `eval/TEST_CASES.md` (Form 5, 20 marks).** Run `npm test`, `npm run conformance`
   (for :8701, :8703, :8765) and `npm run test:e2e`. Columns: id · area · input · expected · actual ·
   pass/fail · bug and fix (if any). Include **failure and edge cases**, not only happy paths: analyzer down,
   timeout, malformed bundle, huge description, empty tool list, unicode/obfuscated text. Many of these already
   exist in `test/orchestrator_failures.test.js` and `test/resilience.test.js`, so list them and add what's missing.
   Leave sections for the A/B/C model tests (owners fill them).
3. **Traceability, `fyp/TRACEABILITY.md` (Form 5, 15 marks).** From `spec/PIPELINE_SPEC.md` and `MID1_REPORT.md`:
   requirement id → module/file → test id(s) → implemented / pending (FYP-2) → acceptance criterion.
4. **Phase 4 parts that don't need new weights** (`handoff/FINAL1_PLAN.md` on `final1/model-c`, Phase 4):
   - Text-threat policy rules (Phase 4.3): Model A poison ≥ fail → FAIL; PMA alone → at most REVIEW;
     `indicator_rule` / `metadata_mismatch` alone → REVIEW. Bump `policyVersion`, add cases to `test/policy.test.js`.
   - A small **Model C stub** on :8704 that follows the contract (`contracts/analyzer-result.schema.json`, with
     `recommendation`) and returns fixed answers. Use it for: the launcher recipe, the UI card, and the two required
     tests: **verdict identical with Model C on and off** over every demo and adversarial case, and **Model C down →
     scan completes, triage `unavailable`, verdict unchanged**.
   - `npm run analyzer:model-a` / `analyzer:model-c` scripts and the `model_c` launcher recipe.
5. **Your handbook files:** your entries in `fyp/AI_USAGE_LOG.md` (what an agent helped with, how you checked it)
   and `fyp/ownership/muhammad.md`, written by you.

⛔ Ask Talha before changing anything under `model_a_service/`, `model_b_service/` or `training/`, and coordinate
with Mustafa before touching `model_c_service/` (his). Your stub lives in `test/` or `scripts/`, not in his folder.
