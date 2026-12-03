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

## Data audit before the final run (2026-12-03)
Checked on `model-b-v83-data`:
- **Passes:** each class is spread evenly over the 3 folds (e.g. path 148/148/147); folds are repo-disjoint; 0 exact
  duplicates across folds and 0 conflicting labels; 702 repos, the top 5 hold 3.2% of rows, and no repo holds more
  than 7% of any class; 1,169 fixed-version hard negatives for 1,192 vulnerable functions (paired, as in PrimeVul-style evaluation).
- **Class imbalance:** path 443 … deser 107 (4.1×), and the synthetic twins make cmdi 887 (8.3×). The kernel weights
  positives per class (capped at 3.0). Sweep 2 also tries half the synthetic twins.
- **Shortcut 1, language:** positive rate is JS 12.5%, Python 4.8%, TS 2.1%. Random ordinary negatives for fold-0
  training had 34 JS functions for 151 vulnerable JS functions.
- **Shortcut 2, length:** vulnerable median 1,096 chars vs ordinary 453 (random sample: 408 vs 960).
- **Fix:** `strat=True` samples ordinary negatives with the positives' language × length-quartile mix (checked
  locally: JS 151/151, median length 960/960). Validation rows are unchanged, so scores compare with sweep 1.
  Validation now also reports recall and ordinary-flag rate per language.
- Deserialization positives are Python only (no JS/TS examples exist in the sources). This is documented as a limit.

## All configurations tried so far (fold 0)
- v8 sweep (2026-10-11, older data): GraphCodeBERT LoRA r16/r32/r64, all-linear targets, full fine-tune,
  2× ordinary, no synthetic, UniXcoder LoRA r32. **UniXcoder r32 won** (0.586 vs 0.565 next).
- v8.3 sweep 1: see the table above. **Pairwise loss won.**
- v8.3 sweep 2: see below. **`unix_r32_pair` stays the winner** and is the final config.

## Sweep 2 (2026-12-03, kernel `model-b-v83` version 2, T4 x2, 2.8 h; same fold-0 validation rows)

| Config | Ordinary negatives | Synthetic cmdi twins | Macro PR-AUC | Recall | Precision | Ordinary flagged | Pair accuracy | Best epoch |
|---|---|---|---|---|---|---|---|---|
| **`unix_r32_pair`** (control rerun) | random | all | **0.7547** | 0.662 | 0.707 | 1.40% | 0.908 | 3 |
| `unix_r32_pair_strat` | language × length matched | all | 0.7226 | 0.670 | 0.700 | 1.60% | 0.882 | 6 (last) |
| `unix_r32_pair_strat_syn05` | language × length matched | half | 0.7106 | 0.569 | 0.707 | 1.93% | 0.898 | 4 |

Per language (validation, at each run's tuned threshold), recall / ordinary flagged:

| Config | JavaScript (82 vuln, 98 ordinary) | Python (205, 611) | TypeScript (107, 791) |
|---|---|---|---|
| `unix_r32_pair` | 0.66 / 4.1% | 0.72 / 1.6% | 0.56 / 0.9% |
| `unix_r32_pair_strat` | 0.71 / 3.1% | 0.72 / 1.8% | 0.54 / 1.3% |
| `unix_r32_pair_strat_syn05` | 0.65 / 2.2% | 0.55 / 2.7% | 0.54 / 1.3% |

- The control rerun gives 0.7547 vs 0.7545 in sweep 1, so a rerun with the same seed reproduces the score.
- Matched sampling costs 0.032 macro PR-AUC. That is outside the 0.01 tie band, so it does not win. It slightly
  helps JavaScript (recall +0.05, false alarms 4.1% → 3.1%). Its validation score was still rising at the last
  epoch, so a longer run might close part of the gap. That was not tested.
- Halving the synthetic twins costs 0.044 and hurts path traversal (recall 0.41) and deserialization (0.39).
- Known weak spot for the model card: TypeScript recall (0.56) is the lowest of the three languages, and
  JavaScript has the highest ordinary false-alarm rate (4.1%, on only 98 functions).

## Final run
`STAGE = "final"`, `FINAL_CONFIG = "unix_r32_pair"`: 3-fold CV, out-of-fold thresholds, then one fit on the whole
pool and a single evaluation on the locked tests. **Not started yet:** on 2026-12-03 Kaggle refused the push
because the account's 30 h weekly GPU quota is used up. The final run needs about 4 h of GPU time.
