# Model B v8.3 sweep (fold 0 validation only; no test data used)

Source: `sweep_results.json` and the log of Kaggle kernel `model-b-v83` (2026-12-02, T4 x2, 3.0 h). One fold, one
seed, so differences of about 0.02 macro PR-AUC are within noise.

| Config | Pairwise loss | Synthetic cmdi twins | Macro PR-AUC | Recall | Precision | Ordinary code flagged | Vuln/fixed pair accuracy |
|---|---|---|---|---|---|---|---|
| `unix_r32` (v8.2 settings, control) | no | yes | 0.7245 | 0.622 | 0.700 | 0.93% | 0.890 |
| **`unix_r32_pair`** (winner) | yes | yes | **0.7545** | **0.662** | 0.707 | 1.40% | 0.908 |
| `unix_r32_pair_ord2` (2× ordinary negatives) | yes | yes | 0.7098 | 0.596 | 0.706 | 1.27% | 0.921 |
| `unix_r32_pair_nosyn` (real code only) | yes | no | 0.7034 | 0.660 | 0.718 | 1.40% | 0.879 |

- The pairwise margin loss on vulnerable/fixed twins helps (+0.030 macro PR-AUC, +0.04 recall over the control).
- Dropping the 1,280 templated synthetic cmdi twins costs 0.051 macro PR-AUC. That is more than the 0.01 the plan
  allowed, so the rule picks `unix_r32_pair`.
- v8.2's fold-0 score (0.761) is not comparable: v8.3's validation fold no longer contains the 9 evaluation repos
  and now includes the MCP hard negatives, so it is a harder fold.
