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
| **C** v1 | verification of REVIEW findings (advisory only) | `model_c_service/` (:8704), **released** 2026-12-05 (parity PASS 5.56e-07, self-test 5/5); **scoped to `tool_poisoning`** (RESULTS §8) and **confirm-only** — never clears a finding, so `approve` is unreachable (RESULTS §9.1) | `training/model_c/`, kernel `training/model_c/kaggle/train_c.py` | not in git: `model.safetensors` sha256 `e7027125…c8a7be0b`, artifact `1a5297a9…205da00e` | — (advisory; Phase 4 records it) | `training/model_c/RESULTS_model_c_v1.md`, `training/model_c/DATASET_REPORT.md`, `eval/TEST_CASES.md` §4, `model_c_service/MODEL_CARD.md` |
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
| 2026-12-03 | Model C step 1: `textprep.py` fixes the input format and the `model_c_config.json` keys; the no-score/no-severity rule is enforced there, not downstream. | Mustafa |
| 2026-12-03 | Model C step 5: service on :8704 built against a stand-in scorer (`MODEL_C_STUB=1`) so the contract could be settled before training. Conformance passes. | Mustafa |
| 2026-12-03 | `recommendation.per_finding[]` added to `contracts/analyzer-result.schema.json`, with triage checks in `scripts/conformance.js` in the same commit. | Mustafa |
| 2026-12-03 | `release.py --pin` is opt-in and off by default: Model C is advisory, so its pin is a record, and `ruleset.json` belongs to Phase 4. | Mustafa |
| 2026-12-03 | Kaggle pre-flight (`syed0408/model-c-env-check`): T4 15.6 GB, torch 2.11.0+cu130, transformers **5.20.2**. ModernBERT-base loads fine — the plan's "pin transformers or fall back to CodeBERT" risk does not apply. | Mustafa |
| 2026-12-03 | Model C pins `transformers==5.20.2` to match the training image (parity ≤ 1e-3). Deliberately different from Model A's 4.57.1 pin; separate venvs. | Mustafa |
| 2026-12-03 | Kaggle CLI: a legacy `~/.kaggle/kaggle.json` shadows OAuth and breaks every `kernels` call. Moved to `kaggle.json.disabled`; OAuth (`kaggle auth login`) is the working path. | Mustafa |
| 2026-12-03 | `MUSTAFA_FINAL1_HANDOFF.md` (30 Nov) specifies Model C as a prompted local LLM agent. **Superseded** by `handoff/MODEL_C_BRIEF.md` (3 Dec): trained classifier. Its still-valid Phase 3a material kept in `training/model_c/NOTES_phase3a.md`. | Mustafa |
| 2026-12-03 | Model C's rationale now names the file/tool a reviewer must inspect by hand on a coverage-gap REVIEW, not just that a gap exists (`build_manual_checks`). | Mustafa |
| 2026-12-03 | Windows **1024 / stride 768 / max 4** (Talha, brief answer 3): 512 was set for the CodeBERT fallback. 95.5% of B's functions fit one 1024 window, 1024x4 covers >99%. CodeBERT fallback keeps 512/384. | Talha |
| 2026-12-03 | Decision precedence confirmed **reject > uncertain > approve**: a confirmed finding at severity >= medium rejects even with a coverage gap; the gap only rules out approve. Pinned by `TestConfirmedFindingWithCoverageGap`. | Talha |
| 2026-12-03 | `multi_commit_targets.json` is lost; it listed 1,357 targeted advisories but only the 741 in `model-b-v8-data` reached B's code. The 741-GHSA exclusion is correct and complete. | Talha |
| 2026-12-03 | Phase 3a pipeline built: `funcextract.py` (function boundaries), `mcptools.py` (tool declarations + sink functions), `harvest_ghsa.py`, `harvest_text.py`, `build_c_dataset.py`. 201 tests. Numbers in `training/model_c/DATASET_REPORT.md`. | Mustafa |
| 2026-12-03 | Hard negatives are selected by the project's **own** sink tables, not a new list: the Python table is imported from `ast_taint_analyzer`, the JS/TS one transcribed from `src/mcpsecure/analyzers/builtin/ts_taint.js` with 4 tests that fail on drift. One caught the transcription missing 15 of 42 `fs` sinks. | Mustafa |
| 2026-12-03 | Model A's two tool-catalog exclusions are now **checked**, not honoured by name: the catalogs key on publisher domain and npm/PyPI package while the registry uses a reverse-DNS namespace (`compare.ac` vs `ac.compare`). Drops 52,837 of 157,500 registry rows (33.5%); 14,826 usable repositories remain. | Mustafa |
| 2026-12-03 | `build_c_dataset.py` **refuses to run** while `declared_sources.verified` is false, i.e. until `model-a-v12-data` and `model-b-v83-data` are shared. Overlap violations have no override at all. | Mustafa |
| 2026-12-03 | PMA (preference manipulation) is **not covered** by Model C: the only permitted source would be hand-written examples, and a set small enough to hand-write cannot support a 0.90 precision threshold. C returns `uncertain` for PMA; the plan's documented fallback. | Mustafa |
| 2026-12-03 | Key 4 of the overlap check (5-gram Jaccard >= 0.80) catches near-identical text, **not** renamed near-duplicates: one identifier renamed in a 7-line function drops Jaccard to 0.224. Keys 1-3 and the 792-repo exclusion carry the weight. Stated rather than tuned. | Mustafa |
| 2026-12-03 | **Blocked:** `gh` 2.106.0 installed but not authenticated. Every code example and benign tool description is read from published source via the GitHub API; the unauthenticated limit is 60/hour and the harvest needs thousands. Needs `gh auth login` (no scopes). | Mustafa |
| 2026-12-04 | Talha supplied `model-a-v12-data` and `model-b-v83-data`. `exclusions.json` rebuilt from all five A/B datasets; `declared_sources.verified` is now **true** and the Model C build gate is open. | Talha |
| 2026-12-04 | v8.3's 123 `mcp_hardneg` rows were **already in v8.2**: 123/123 code hashes and 123/123 repos match. v8.3 re-labelled existing rows rather than collecting new code, so the 792-repo exclusion set is unchanged. The 17 repo names are recorded in `exclusions.json`. | Mustafa |
| 2026-12-04 | Hard negatives are labelled by **measured** taint reachability (`taint_label.py`), not by the assumption that a server with no advisory is safe. Reachable-and-unsanitized functions are excluded rather than labelled either way, and counted. | Mustafa |
| 2026-12-04 | A harvest request that fails on a network error is no longer cached: `null` in the cache is indistinguishable from a 404, so a dropped connection used to become a permanently missing row. | Mustafa |
| 2026-12-05 | **Deviation from the brief:** training ran on Mustafa's RTX 3080 under WSL, not the Kaggle T4 the brief specifies. Kaggle's OAuth token expires every 3 h without refreshing, the queue ran for hours, and `push.py` pushed the kernel before the dataset finished processing, so the first run died on an empty `/kaggle/input`. Disclosed in `RESULTS_model_c_v1.md` §1 and §7. | Mustafa |
| 2026-12-05 | The fitted thresholds **crossed** (`t_c` 0.5255 below `t_r` 0.6109): both targets were met across the middle of the range, so each search ran past the other. `reconcile_thresholds` makes the overlap the uncertain band (`t_c` 0.6109, `t_r` 0.5255). A crossed pair would have returned `uncertain` never, and reported 318 coin-flip rows as confirmed. | Mustafa |
| 2026-12-05 | **v1 is scoped to `tool_poisoning`.** Pairwise vulnerable-vs-its-own-fix is 0.999 on text but 0.668 out-of-fold and 0.523 on the locked test for code, with 88.6% of code pairs within 0.05. The pooled code numbers come from separating advisory provenance (paired fixes 0.533) from unrelated benign code (0.173), not from judging the code. Code is reported as a measured negative result. | Mustafa |
| 2026-12-05 | `model_c.self_test()` was **left failing** rather than edited to pass: it probed `command_injection` code and the model ranks a trivially safe function (0.6108) above a blatantly vulnerable one (0.2004). **Resolved by narrowing what v1 claims, not by lowering the bar** — the probe is now asserted the only honest way, that an out-of-scope finding must come back `uncertain`. 5 of 5 at release. | Mustafa |
| 2026-12-05 | **`artifact_hash` was a property of the checkout, not the artifact.** `file_hash` folds `model_c.py` and `textprep.py` in, and with `core.autocrlf=true` and no `.gitattributes` they checked out as CRLF on Windows (`01023f6c…`) and LF everywhere else (`78370976…`). The published value was the Windows one, so the pin could not show that the evaluated artifact is the demonstrated one. Found by Talha in review. `.gitattributes` now pins those two files to LF — no content change, the index was already LF. `model_a_service/model_a.py` has the same latent bug; Talha's call. | Mustafa |
| 2026-12-05 | **Confirm-only mode.** v1 confirmed only 37.5% of unseen injections and *rejected* the misses, and `recommend()` advises `approve` when every REVIEW-driving finding is rejected — so v1 could have told an operator a genuinely poisoned server was safe to install. `decide_scoped` now withholds `reject`, making `approve` unreachable. Implemented there and not in `decide_finding`, so `parity_check.py` keeps guarding the `t_r` boundary. Costs the 0.9387 false-positive rejection as a live feature; it becomes a v2 item. Nothing refitted, locked test not rescored. Found by Talha in review. | Mustafa |
| 2026-12-05 | The 36 hand-written probes were labelled **`FAIL` in `bias_report.json` and "inconclusive" in RESULTS §4.3** — both mine, and contradictory. Neither label is emitted now: the measurement (0 of 12 poisoned confirmed, p 0.005–0.152) is stated with both readings beside it. Inconclusive about the corpus task (probe length and form are confounded); a real limitation about real inputs, since about a third of real descriptions are under 120 characters. Now in the model card. | Mustafa |


## Final-1 retrains (in progress)
| model | data | Kaggle kernel | state |
|---|---|---|---|
| A v1.2 | `model-a-v12-data` (public sources only, no LLM-generated training rows; see `training/DATASET_SOURCES_final1.md`) | `muhammadtalhaqamar/model-a-v12` | done; not chosen (PMA dropped, no poison FAIL threshold; `eval/results/model_a_v12_compare.md`) |
| B v8.3 | `model-b-v83-data` (eval repos removed, 123 MCP hard negatives, 1,157 twin pairs) | `muhammadtalhaqamar/model-b-v83` | sweeps 1+2 done, winner `unix_r32_pair` (`eval/results/model_b_v83_sweep.md`); final run done on `muhammadbintaimur/model-b-v83`; fails the gate, v8.2 stays (`eval/results/model_b_v83_final.md`) |
| A v1.3 | `model-a-v13-data` (v1.2 + research-backed PMA with paired neutral twins; see `training/DATASET_SOURCES_final1.md`) | `muhammadtalhaqamar/model-a-v13` | done 2026-12-03; **locked** (released into `model_a_service/`, parity PASS); hand-written set still to be reported (`eval/results/model_a_v13_compare.md`) |
