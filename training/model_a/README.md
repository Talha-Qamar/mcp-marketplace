# Model A: tool-description classifier (Final-1)

Model A detects **tool poisoning** and **preference manipulation** in MCP tool descriptions. It
is a fine-tuned local encoder with two sigmoid outputs (`poison`, `pma`), served under the
existing `model_a` analyzer slot. No LLM runs in the scan path (NFR-P2, NFR-S2, NFR-R2).
Small open LLMs are used once, offline, to generate part of the training data (see Licences below).

The design and rationale are in the team doc "MCP Secure — Final-1 Plan: Model A & Model C".

## v1 build log (17 Nov 2026)

This is the record of the v1 build. The locked model is now v1.3: see `model_a_service/MODEL_CARD.md`.

| Step | State |
|---|---|
| Harvest real tool descriptions (246 corpus repos) | Done: 14,660 tools |
| MCPTox split frozen | Done: 9 held-out servers, 271 poisoned (20.3%) |
| Generation (Kaggle `model-a-gen`, prompts v3) | Done: 12,300 rewrites in 70 min; 2 smoke tests first |
| Dataset v1 (`data/dataset_v1/`) | Done: train 17,509 (29% poison, 25% PMA, 46% benign), 3 balanced folds, all checks passed |
| Baselines on v1 (`data/dataset_v1/baselines.json`) | Done: regex 0.7% recall on unseen MCPTox servers; TF-IDF 98.5% (MCPTox is easy), 69% on adversarial poisons |
| Backbone diagnostics (`kaggle_diag/`) | DeBERTa-v3 diverges to NaN on transformers 5.23, trains cleanly on 4.57.1 → separate pinned job |
| Sweep | Running: `model-a-v1` (ModernBERT-base full/LoRA, RoBERTa-base, ModernBERT-large) and `model-a-v1-deberta` |
| Final training + locked evaluation | Next, after the sweep |

Decisions recorded on the way (each with evidence in this folder):

* SmolLM3-3B writes no poisoned rewrites. In the smoke test it produced harmless advice instead of attacks, and those labels would teach false alarms on security-aware descriptions. Qwen3-4B takes its poison tasks.
* Filters were tuned after reading what they rejected. A length-ratio cap was dropping short seeds that grew naturally (2,752 rows), and a similarity floor was dropping strong persuasion, translations and attack-only rewrites whose labels were still correct.
* The REVIEW threshold rule was tightened to precision ≥ 0.80 and ≤ 0.5% of real tools flagged. The looser rule sent 25% of wild repos to REVIEW in the debug run.
* Configurations are compared on PR-AUC averaged with recall at 1% false alarms on real tools. PR-AUC alone saturates at ~0.999 on this data. Every run also reports its train-vs-validation gap, as an overfitting check.

## Run it

From this folder, with the Kaggle CLI that Model B used:

```bash
# 2. generation (~3 GPU hours on T4 x2)
kaggle datasets create -p kaggle_gen/upload            # first time; later: kaggle datasets version -p kaggle_gen/upload -m "tasks v1"
kaggle kernels push -p kaggle_gen
kaggle kernels status muhammadtalhaqamar/model-a-gen
kaggle kernels output muhammadtalhaqamar/model-a-gen -p data/work/gen

# 3. assemble the frozen dataset
python3 -I build_dataset.py data/work data/dataset_v1
#    -> check data/dataset_v1/DATASET_REPORT.md; review data/dataset_v1/review_queue.jsonl
cp data/dataset_v1/*.jsonl kaggle_train/upload/ 2>/dev/null || (mkdir -p kaggle_train/upload && cp data/dataset_v1/*.jsonl kaggle_train/upload/)
echo '{"title":"model-a-v1-data","id":"muhammadtalhaqamar/model-a-v1-data","licenses":[{"name":"CC-BY-4.0"}]}' > kaggle_train/upload/dataset-metadata.json
kaggle datasets create -p kaggle_train/upload

# 4. train: first STAGE="sweep" (edit the default at the top of train_modela.py), read
#    sweep_report.json, set FINAL_CONFIG to the winner and STAGE="final", push again
kaggle kernels push -p kaggle_train
kaggle kernels output muhammadtalhaqamar/model-a-v1 -p data/kaggle_out

# 5. serve
cp -r data/kaggle_out/model_a_v1 model_a_service/
cd model_a_service && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/python serve.py --port 8703
#   marketplace: MCS_ENABLE_MODEL_A=1 MODEL_A_URL=http://127.0.0.1:8703 npm start
```

## Data protocol (mirrors Model B v8)

* `train_pool`: 3 folds grouped by repo / MCPTox server, used for the sweep, CV and thresholds.
* Locked sets, evaluated once at the end:
  * `test_mcptox`: server-disjoint poisoning.
  * `test_pma`: held-out generator family (Phi-4-mini) on wild-repo seeds, plus the held-out strategy `promise`.
  * `test_ood`: adversarial, third-party and hand-written cases.
  * `wild_eval`: the same 46 repos Model B held out, used for false alarms.
* Every generator writes benign, PMA and poisoned rewrites of the same seed, so "LLM-written" is never a shortcut.
* `build_dataset.py` checks that groups never cross train and test, removes near-duplicates of test texts from train (word 5-gram Jaccard ≥ 0.8), drops contradictory labels, and requires every class in every fold.
* Seeds are capped at 400 per repo for train and 150 for test. One connector-generator repo alone had ~6,000 tools.

## Licences

* MCPTox data: CC BY 4.0 (Wang et al., AAAI 2026), attributed.
* MPMA prompts adapted: MIT. MSB variants in test_ood: MIT.
* Generators: Qwen3-4B-Instruct-2507 (Apache-2.0), SmolLM3-3B (Apache-2.0), Phi-4-mini-instruct (MIT). Used for offline data generation only.
* Backbones under test: DeBERTa-v3 (MIT), ModernBERT (Apache-2.0).
