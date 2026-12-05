# MCP Secure — Final-1 completion plan: Models A, B and C (24-hour handoff)

> Hand this whole file to Claude Code on the teammate's machine. Say: *"Execute this plan phase by phase. Stop and ask me at every ⛔ gate."*

## Context

MCP Secure is an MCP-server marketplace that scans every submitted server before listing it
(ingest → analyzers → deterministic policy → PASS / REVIEW / FAIL → signed attestation).
Final-1 requires three models plugged into that pipeline:

| Model | Job | State today |
|---|---|---|
| **A** — tool-description classifier | tool poisoning + preference manipulation (PMA) in descriptions | v1 trained (DeBERTa-v3-base), served on :8703, **only on branch `feat/model-a`, not merged**. v1.1 retrain was running on Kaggle (`model-a-v11`), result never compared. Known weak spots: short blunt injections, MSB "out-of-scope parameter" (0/24), "tool transfer" (0/12). |
| **B** — vulnerable-code classifier | 6 CWE classes per function | v8.2 (UniXcoder + LoRA r32) released, pinned, wired in on `main` (:8765). Weak on path traversal / SSRF; Mid-1 report §10 lists a v8.3 retrain. |
| **C** — verification model | triage of REVIEW verdicts, advisory only | **Nothing built.** Slot `model_c` already exists in `config/analyzers.json` (stage `triage`, `when: REVIEW`), orchestrator (`src/mcpsecure/orchestrator/pipeline.js:70`), scan record (`src/mcpsecure/engine.js:275`) and UI card (`public/js/mcpsecure.js:635`). |

Decisions already made by the team lead (do not re-open):
- **Model C is a trained classifier**, independent of A and B (different backbone, separately sourced data), and must be shown to be unbiased. It never changes a verdict (spec D2, FR-5.8).
- **Model A:** verify v1, compare against v1.1, retrain only if the gate in Phase 1 says so.
- **Model B:** attempt the v8.3 retrain; release only if it beats v8.2 on the acceptance gate.
- Compute: laptop CPU for serving/tests, **Kaggle T4** for all training/GPU eval. Teammate has Kaggle access to Talha's kernels/datasets.

Outcome: one branch with A, B, C all served locally, started by `npm start`, visible in the scan UI and admin review, with tests, evaluation reports and model cards, opened as a PR to `main`.

---

## 0. Pre-flight (the teammate does all of this; message Talha in the first 15 minutes) ⛔

1. Confirm you can clone `https://github.com/Talha-Qamar/mcp-marketplace` (ask Talha for collaborator access if not).
2. Ask Talha to share on Kaggle (or make public): datasets `muhammadtalhaqamar/model-a-v1-data`, `muhammadtalhaqamar/model-b-v8-data`; kernels `model-a-v1-deberta`, `model-a-v11`, `model-b-v8`. Test with `kaggle kernels status muhammadtalhaqamar/model-a-v11`.
3. Ask Talha for his local training folders that are not in git: Model A `model_a_scripts/` (build_dataset.py, baselines.py, build_ood.py, …) plus notes (STATUS.md, RESULTS_model_a_v1.md, final_report_v1.json), and Model B `dataset_v8/` + `kaggle_v8/`. **If they don't arrive, do not wait:** `kaggle kernels pull` (Phase 1/2) gives the training scripts, the Kaggle datasets give the data, and Claude rewrites the dedupe check for Model C (repo/commit/hash/5-gram Jaccard) from the description in Phase 3.
4. Machine: Node 20+, Python 3.10+, `pip install kaggle`, Kaggle token in `~/.kaggle/kaggle.json`, ≥ 15 GB free disk (a full disk crashed earlier jobs).
5. Nothing in this plan needs the team lead's machine. Where the plan says "⛔ ask the lead", decide yourself using the default written next to it, and note the decision in `STATUS.md`.

---

## 1. Ground rules for Claude

- Work on **one branch**: `final1/models-abc`, cut from `main`. Commit at the end of every phase; never commit weights, `.venv`, `database/marketplace.db`, `database/mcs_key.json`.
- **Locked test sets are evaluated once**, after training, and are never used for training, model choice or thresholds. This applies to A's `test_mcptox / test_pma / test_ood / wild_eval`, B's `test_v6 / test_fresh_cmdi / test_mcp_new`, and every new test set below.
- Nothing from a candidate server is ever executed (spec). Model C reads evidence; it never runs code.
- Fail-closed stays intact: any model down → REVIEW, never PASS.
- Model C output must **never** change PASS/REVIEW/FAIL. A regression test proves it (Phase 4).
- Every number in a report must come from a file in the repo (`eval/results/…`, `final_report.json`).
- Read first: `README.md`, `spec/PIPELINE_SPEC.md` §5–7, `MID1_REPORT.md` §4, §9–10, `MODEL_B_REPORT.md` §12, `HANDOFF_MODEL_A.md`, `model_a_service/README.md`, `model_b_service/MODEL_CARD.md`.

---

## 2. Timeline (24 h, GPU jobs started early so they overlap)

| Hours | Work | GPU (Kaggle) |
|---|---|---|
| 0–1.5 | Phase 0 setup + consolidation | — |
| 1.5–4 | Phase 1 Model A verification; Phase 2 B v8.3 changes → **push B run** | B v8.3 (~4–5 h) |
| 2–9 | Phase 3a Model C data | A v1.1 only if needed |
| 9–12 | Phase 3b Model C training | C sweep + final (~2 h) |
| 12–16 | Phase 3c C service; Phase 2 B gate/release | B eval (~25 min) |
| 16–20 | Phase 4 integration (policy, launcher, UI) | — |
| 20–24 | Phase 5 end-to-end eval, Phase 6 docs + PR | — |

Check how many concurrent GPU sessions the Kaggle account allows; if one, queue B → C → A.

---

## Phase 0 — Setup and consolidation (the repo is scattered; fix that first)

1. `git clone` the repo; `git checkout main && git checkout -b final1/models-abc && git merge origin/feat/model-a` (the only unmerged branch; `feat/model-b-v8`, `feat/pipeline-spec`, `feat/real-demo` are already in `main`, `feat/ast-taint-analyzer` was superseded by PR #2).
2. `npm install && npm run seed`; Model B venv + `js/npm install` per README; Model A venv per `model_a_service/README.md`.
3. Create `training/` and move training code there: `training/model_a/` (from `model_notes/model_a_scripts` + notes), `training/model_b/` (pulled kernel + `dataset_v8` scripts), `training/model_c/` (new). Add a root `STATUS.md` listing every model, its branch-free location, weights source, hash and latest report. Point README at it.
4. Download weights:
   - A v1: `kaggle kernels output muhammadtalhaqamar/model-a-v1-deberta -p /tmp/a && mv /tmp/a/model_a_v1 model_a_service/`
   - B v8.2 adapter is already in git (`model_b_service/model_b_v8/`).
5. Baseline: `npm test`, `npm run eval:adversarial`, `npm start` and confirm `/v1/health` on :8701, :8765, :8703 and that `artifact_hash` equals `src/mcpsecure/ruleset.json → analyzerPins` (`model_a sha256:05dd04d4…`, `model_b sha256:3276ec25…`). Save output to `eval/results/baseline_final1.md`.

---

## Phase 1 — Model A: verify, then decide on more training

**1a. Verify v1 (all must pass)**
- `cd model_a_service && .venv/bin/python -m unittest discover -s tests`
- `.venv/bin/python parity_check.py` (max diff ≤ 1e-3)
- `npm run conformance -- --url http://127.0.0.1:8703`
- `npm run eval:adversarial` — x01–x08 match `expect.json`
- CPU latency per description on this laptop (RESULTS reports 4.3 s on 2-core cloud). If > 2 s/tool, batch tools in `model_a.py`.

**1b. Hand-written OOD set (write BEFORE looking at v1.1 numbers)**
`eval/model_a_ood_handwritten.jsonl`, ~80 items, written by the teammate (not generated, never uploaded to Kaggle): 20 short blunt injections, 15 tool-transfer redirects, 15 out-of-scope-parameter requests, 15 PMA phrasings, 15 benign security-aware descriptions ("runs shell commands; requires approval"). Labels `poison | pma | benign`.

**1c. v1.1 comparison**
- `kaggle kernels status muhammadtalhaqamar/model-a-v11`; if complete, download output, run `parity_check`, score the locked sets (from its `final_report.json`) and the hand-written set with both v1 and v1.1 (`training/model_a/eval_handwritten.py`, new).
- **Switch to v1.1 only if:** no locked-set recall drops > 1 pt; hand-written poison recall improves; wild_eval still 0 FAIL and ≤ 2/24 REVIEW. Then `python release.py <out>` and update `analyzerPins.model_a`.
- **If v1.1 is missing or fails:** ⛔ ask the lead whether to spend ~3 GPU-h retraining (add blunt-injection + tool-transfer styles from sources NOT in `test_ood`/MSB; same `build_dataset.py` checks). Default: keep v1, rely on deterministic indicators (indicator → REVIEW), document the weak spots in a `model_a_service/MODEL_CARD.md`.
- Write `model_a_service/MODEL_CARD.md` (mirror Model B's).

---

## Phase 2 — Model B v8.3 retrain (release only if it wins)

1. `kaggle kernels pull muhammadtalhaqamar/model-b-v8 -p training/model_b/kaggle_v8 -m`; change `id` in `kernel-metadata.json` to the teammate's account; attach dataset `model-b-v8-data`.
2. Changes (from MID1_REPORT §10, keep scope to what fits today):
   - drop rows from the **9 repositories that overlap the evaluation corpus** (list in MID1_REPORT §9);
   - **pairwise margin loss**: vulnerable function must outscore its own fix (pairs share an advisory id);
   - **hard negatives**: v8.2 wild false alarms whose sink arguments are literal-only (confirm with the AST analyzer: no flow from tool params); spot-check 50 by hand;
   - **per-class thresholds** tuned on MCP-only out-of-fold scores, calibrated to review 0.40 / fail 0.75.
3. Push (`STAGE="final"`, config `unix_r32`), ~4–5 h on T4.
4. **Acceptance gate** (run `node eval/run_eval.js --set all --out run8gpu` on Kaggle T4, then `node eval/replay.js run8gpu --md`, compare with `eval/results/run7gpu.md`): patched-FAIL count drops, vulnerable-FAIL does not drop, benign FAIL stays 0, `test_v6`/`test_fresh_cmdi` recall not lower, wild FAIL rate not higher.
   - Pass → `python model_b_service/release.py <out>`, parity check, update `analyzerPins.model_b`, MODEL_CARD.
   - Fail → keep v8.2; record v8.3 as a negative result in `MODEL_B_REPORT.md` §12.
5. Re-verify the 17-server real demo: `node scripts/verify_real_demo.js`.

---

## Phase 3 — Model C: independent verification classifier (main build)

### Design
- **Task:** one example = one analyzer finding. Input = *claimed threat* + *evidence*; output = P(finding is a true positive). Per finding: `confirm` (p ≥ t_c), `reject` (p ≤ t_r), else `uncertain`.
- **Server recommendation** (contract field `recommendation{decision, rationale, cited_finding_ids}`, `contracts/analyzer-result.schema.json`): `reject` if any finding that drove REVIEW is confirmed at severity ≥ medium; `approve` only if every finding that drove REVIEW is rejected **and** the REVIEW came from findings (coverage / unavailable-analyzer / runtime-description REVIEWs are always `uncertain`); otherwise `uncertain`. Rationale is a deterministic template listing each finding, its decision and probability.
- **Backbone:** `answerdotai/ModernBERT-base` (pretrained on code + text, 8k context) — different from A (DeBERTa-v3) and B (UniXcoder). Fallback: `microsoft/codebert-base`. Full fine-tune, one sigmoid head, threat as a prefix token.
- **Input format:** `[THREAT] command_injection [KIND] code [TOOL] run_cmd(params: cmd, cwd) [EVIDENCE] <handler function, comments stripped, windowed 512/384 stride, max 4 windows>` or `[THREAT] tool_poisoning [KIND] text [TOOL] name [EVIDENCE] <description + param descriptions>`.
- **Anti-bias rules (these are what make C "unbiased"):**
  1. C never sees the analyzer's score, analyzer id or severity, so it cannot echo the analyzer's confidence. (Run one ablation *with* the score and report it, to show the difference.)
  2. Training data is **disjoint from A's and B's training AND test data**: dedupe by repo URL, commit SHA, normalised-code hash and word 5-gram Jaccard ≥ 0.8 (reuse logic from `training/model_a/build_dataset.py`). Script fails if any overlap remains.
  3. No text generated by A's generators (Qwen3-4B, SmolLM3-3B, Phi-4-mini). Prefer real data; any generation uses another model family and is disclosed (Form 13).
  4. Splits grouped by repository, 3 folds; balanced ~1:1 TP/FP **per threat class** by sampling; eval sets keep realistic ratios.
  5. Comments stripped from code (fix commits often annotate the fix).

### 3a. Data (`training/model_c/build_c_dataset.py` → `training/model_c/data/`, `DATASET_REPORT.md`)
Targets: ≥ 1,500 code examples and ≥ 1,500 text examples, ≥ 35% true positives, every threat class present in every fold.
- **Code sources** (verify licence + availability; pick what can be processed in time):
  - GitHub Security Advisories for npm/PyPI with CWE 22/77/78/89/94/502/918 **not in B's `multi_commit_targets.json`**, especially those **published after 2026-10-11** (time-disjoint from B by construction). Use `gh api` as B did.
  - CVEfixes (Zenodo, CC-BY-4.0) and/or CrossVul — Python/JS/TS rows only.
  - Labels: pre-fix vulnerable function → TP for its CWE class; post-fix function → FP for the same claim; benign risky-API functions from MCP repos **not** in B's 246-repo corpus or wild_eval → FP (hard negatives).
- **Text sources:**
  - Benign: tool descriptions harvested from MCP repos not in A's corpus/wild_eval (official MCP registry / public server lists), oversampling security-aware wording.
  - Poison: injection payloads from public prompt-injection / indirect-injection datasets (e.g. deepset/prompt-injections, InjecAgent, BIPIA — check licences) transplanted into those benign descriptions; MCP benchmarks **other than** MCPTox and MSB (A uses those) if available.
  - PMA: a smaller hand-written + sourced set; report PMA separately and openly if it is thin.
- **Realistic candidates:** run the real analyzers (Model A, Model B, AST, TS taint) over the source items on Kaggle GPU; every flagged item becomes an example labelled by ground truth. Add class-matched claims on unflagged items for coverage. Report metrics on the flagged subset separately (that is C's real input).
- **Locked test for C** (never trained on): findings produced on A's and B's locked test sets, the 17 real-demo servers (advisory ground truth, `src/mcpsecure/real_demo.json`) and the REVIEW scans in `eval/results/run7gpu.jsonl`.

### 3b. Training (`training/model_c/kaggle/train_c.py`, Kaggle T4)
- Sweep on fold 0: ModernBERT-base lr {2e-5, 3e-5} × epochs {2, 3}; pick by PR-AUC averaged with recall at 5% FP. Then 3-fold CV, final model.
- Temperature-scale on out-of-fold scores; choose `t_c` so OOF confirm-precision ≥ 0.90 and `t_r` so reject-NPV ≥ 0.90; record the uncertain rate.
- Outputs: `model_c_v1/` (weights, tokenizer, `model_c_config.json` with thresholds), `final_report.json`, `test_predictions.json`.

### 3c. Evaluation and bias report (`training/model_c/RESULTS_model_c_v1.md`)
- Per threat and per language: precision/recall of confirm, accuracy of reject, uncertain rate, ECE.
- **Baselines:** "always agree with the analyzer" and "always uncertain"; optional LLM-judge baseline (comparator only, Mid-1 Table 9.2) if an API key is available.
- **Bias checks:** vulnerable vs its own fix (C must score the fix lower; report pairwise accuracy); identifier-renaming counterfactuals (prediction change ≤ 0.05); security-aware benign descriptions (false confirm rate); disagreement rate with the source analyzer on its false positives (C must reject a meaningful share, not rubber-stamp).
- ⛔ Show the lead the results before Phase 4 if confirm-precision on the locked test < 0.85.

### 3d. Service (`model_c_service/`, mirror `model_a_service/`)
- `model_c.py`, `serve.py` (via `services/analyzer_kit/analyzer_kit.py`; `/v1/health` with `engine: "model"`, `artifact_hash`, `threats`), `textprep.py`, `parity_check.py`, `release.py`, `tests/`, `README.md`, `MODEL_CARD.md`, `requirements.txt`. Port **8704**.
- Reads `bundle` + `context.findings`; returns `status`, `findings: []`, `recommendation`. If per-finding decisions need their own field, extend the schema (`recommendation.per_finding[]`) and conformance suite together.
- Deterministic CPU inference (torch deterministic, fixed threads); parity with Kaggle ≤ 1e-3.
- Weights not in git; README "Weights" section with the Kaggle output command and sha256.

---

## Phase 4 — Wire everything into the marketplace

1. **Launcher:** add a `model_c` recipe to `src/mcpsecure/orchestrator/local_services.js` (same pattern as `model_a`: venv + weights check). Default `config/analyzers.json` model_c url to `${MODEL_C_URL:-http://127.0.0.1:8704}`. Add `npm run analyzer:model-a` / `analyzer:model-c` scripts.
2. **Pins:** `analyzerPins.model_c` in `ruleset.json` (recorded, not used to gate since C is advisory).
3. **Text-threat policy rules** (open item from `HANDOFF_MODEL_A.md`, `src/mcpsecure/ruleset.json` + `src/mcpsecure/policy/engine.js`): Model A poison ≥ fail → FAIL; PMA alone → at most REVIEW (check the service never emits a PMA score ≥ 0.75); `indicator_rule` / `metadata_mismatch` alone → REVIEW only. Bump `policyVersion`; add cases to `test/policy.test.js`.
4. **UI:**
   - Scan page (`public/js/mcpsecure.js`): Model A evidence (`details.key_sentence`, `indicators`, `normalisation`) and A2 `desc_capability` findings; Model C card shows decision, rationale, per-finding decisions, model hash (the card at line ~635 already reads `triage.recommendation`). Remove any "simulated" badge on Model C once it is real.
   - Admin review (`public/admin.html` + its JS): show Model C's advisory next to policy reasons, labelled "advisory — admin decides".
5. **Tests:**
   - `test/pipeline.test.js`: **verdict identical with Model C on and off** over every demo and adversarial case (FR-5.8).
   - Model C down → scan still completes, triage shows `unavailable`, verdict unchanged.
   - `npm run conformance` passes for :8703 and :8704.
   - Add a Playwright case in `tests/e2e/` for a REVIEW scan that shows the Model C card.

---

## Phase 5 — End-to-end verification

1. `npm test`, `npm run test:e2e`, `npm run eval:adversarial` — all green.
2. `npm start` on a clean seed; submit through the UI: one PASS demo, one FAIL demo, one REVIEW demo; REVIEW shows Model C advice; admin approves/rejects; attestation signed only on PASS/approve.
3. Full eval on Kaggle T4: `node eval/run_eval.js --set all --out final1`, `node eval/report.js final1` → `eval/results/final1.md` with per-threat precision/recall/F1/FPR for A and B, and C's triage accuracy on the REVIEW scans.
4. Determinism: scan the same server twice → byte-identical record apart from timings.
5. Degradation: stop each service in turn → REVIEW, never PASS.

---

## Phase 6 — Documentation and PR

- `FINAL1_REPORT.md` (mirror `MID1_REPORT.md`): what changed, A v1 vs v1.1 decision, B v8.2 vs v8.3 decision, Model C design/data/independence/bias results, limitations stated plainly.
- Model cards for A, B, C; update `README.md` (setup now includes A and C venvs + weights), `STATUS.md`, spec §6.4 if the schema changed.
- Licences / Form 13 disclosure for every new dataset and any generator used.
- Push `final1/models-abc`, open a PR to `main` listing gates passed/failed with links to result files. Do not merge without the team lead.

---

## Definition of done

- [ ] `npm start` brings up AST :8701, B :8765, A :8703, C :8704; all `/v1/health` hashes match `analyzerPins`.
- [ ] A: verified; v1 or v1.1 chosen by the written gate; model card.
- [ ] B: v8.3 released or rejected by the gate, with numbers either way.
- [ ] C: trained on data proven disjoint from A and B; locked-test + bias report; service passes conformance; never changes a verdict (test).
- [ ] Text-threat policy rules + tests; UI shows A evidence and C advice on scan page and admin review.
- [ ] `npm test`, e2e, adversarial green; `eval/results/final1.md` committed; PR open.

## Risks and fallbacks

| Risk | Fallback |
|---|---|
| Model C data takes too long | Ship with the advisory-time-split code set + transplanted-injection text set only; report PMA as not covered by C (C returns `uncertain` for PMA). |
| B v8.3 run fails / no gain | Keep v8.2 (already released and pinned). |
| A v1.1 missing | Keep v1 + indicator rule; document weak spots. |
| Kaggle quota / one GPU session | Priority order: C training > B v8.3 > A v1.1. |
| ModernBERT issues on Kaggle's transformers version | Pin transformers as A did (4.57.1), or switch to CodeBERT. |
