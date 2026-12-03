# MCP Secure: model status (Final-1)

Where every model lives, where its weights come from, which hash is pinned, and its latest report.
Work branch: `final1/models-abc` (cut from `main`, `feat/model-a` merged in).

| Model | Job | Service (port) | Training code | Weights source | Pinned hash (`ruleset.json → analyzerPins`) | Latest report |
|---|---|---|---|---|---|---|
| **A** v1.3 (locked) | tool poisoning + PMA in descriptions (DeBERTa-v3-base) | `model_a_service/` (:8703) | `training/model_a/build_v13.py`, `training/model_a/kaggle_v13/` | `kaggle kernels output muhammadtalhaqamar/model-a-v13`, folder `model_a_v13/` (not in git). `model.safetensors` sha256 `83c560ea…5296b3d5` | `model_a sha256:7954c15e…` | `model_a_service/MODEL_CARD.md`, `eval/results/model_a_v13_compare.md`, `eval/TEST_CASES.md` §2 |
| **A** v1 (previous) | same | kept for comparison as `model_a_v1/` (`MODEL_A_DIR`) | `training/model_a/` | `muhammadtalhaqamar/model-a-v1-deberta`; sha256 `c0381322…09b33bd3` | not pinned | `training/model_a/RESULTS_model_a_v1.md` |
| **A** v1.1 | candidate retrain | — | Kaggle kernel `muhammadtalhaqamar/model-a-v11` | kernel output (status: COMPLETE, not yet compared) | — | pending Phase 1c |
| **B** v8.2 | vulnerable code, 6 CWE classes (UniXcoder + LoRA r32) | `model_b_service/` (:8765) | `training/model_b/kaggle_v8/` (pulled kernel `model-b-v8`) | adapter in git: `model_b_service/model_b_v8/` | `model_b sha256:3276ec25…` | `MODEL_B_REPORT.md`, `model_b_service/MODEL_CARD.md`, `training/model_b/NOTES_v8.md` |
| **B** v8.3 | retrain candidate (`unix_r32_pair`) | not released | `training/model_b/kaggle_v83/` | kernel output `muhammadbintaimur/model-b-v83` | — | `eval/results/model_b_v83_final.md`: fails the acceptance gate (fewer false alarms, lower recall at FAIL); v8.2 stays |
| **C** v1 | verification of REVIEW findings (advisory only) | `model_c_service/` (:8704), not built | `training/model_c/` | — | — | pending Phase 3 |
| AST taint | deterministic code analyzer | `ast_taint_analyzer/` (:8701) | — | — | — | `README.md` |

## Notes

- Policy version: `policy-v8` (v8 adds the text-threat rules: Model A poison ≥ fail → FAIL; PMA alone ≤ REVIEW;
  `indicator_rule` / `metadata_mismatch` alone = REVIEW).
- Model C slot is wired on :8704 (`config/analyzers.json`). Until `model_c_service/` lands, `MCS_MODEL_C_STUB=1`
  runs `scripts/model_c_stub.py` (fixed answers, integration and tests only).
- `training/model_a/` is copied from the local Model A notes (`model_a_scripts/` + reports); the data
  itself is on Kaggle (`muhammadtalhaqamar/model-a-v1-data`).
- Model B's local `dataset_v8/` build scripts are not on this machine. The training kernel is in
  `training/model_b/kaggle_v8/`; the data is on Kaggle (`muhammadtalhaqamar/model-b-v8-data`).
- Weights are never committed (`.gitignore`).

## Decisions log

| Date | Decision | By |
|---|---|---|
| 2026-12-02 | Phase 0 done: branch cut, `training/` created, baseline in `eval/results/baseline_final1.md`. | lead |

## Final-1 retrains (in progress)
| model | data | Kaggle kernel | state |
|---|---|---|---|
| A v1.2 | `model-a-v12-data` (public sources only, no LLM-generated training rows; see `training/DATASET_SOURCES_final1.md`) | `muhammadtalhaqamar/model-a-v12` | done; not chosen (PMA dropped, no poison FAIL threshold; `eval/results/model_a_v12_compare.md`) |
| B v8.3 | `model-b-v83-data` (eval repos removed, 123 MCP hard negatives, 1,157 twin pairs) | `muhammadtalhaqamar/model-b-v83` | sweeps 1+2 done, winner `unix_r32_pair` (`eval/results/model_b_v83_sweep.md`); final run done on `muhammadbintaimur/model-b-v83`; fails the gate, v8.2 stays (`eval/results/model_b_v83_final.md`) |
| A v1.3 | `model-a-v13-data` (v1.2 + research-backed PMA with paired neutral twins; see `training/DATASET_SOURCES_final1.md`) | `muhammadtalhaqamar/model-a-v13` | done 2026-12-03; **locked** (released into `model_a_service/`, parity PASS); hand-written set still to be reported (`eval/results/model_a_v13_compare.md`) |
