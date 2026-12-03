# Model B v8.3 final run vs v8.2 (acceptance check)

Sources: `final_report.json` / `test_predictions.json` of v8.2 (`model_b_service/model_b_v8/`) and of the v8.3 final
run. The v8.3 final run used Kaggle kernel `muhammadbintaimur/model-b-v83`, a copy of `muhammadtalhaqamar/model-b-v83`
with only `STAGE = "final"` changed. It ran on 2026-12-03, T4 x2, about 4 h, on Muhammad's GPU quota because Talha's
weekly quota was used up. Config: `unix_r32_pair`. The three locked test sets have identical ids in both runs.
FAIL / REVIEW = calibrated 0.75 / 0.40.

| Set | Metric | v8.2 | v8.3 |
|---|---|---|---|
| test_v6 (45: 23 vuln, 22 fixed) | vulnerable caught at FAIL | **23** | 21 |
| | vulnerable caught at REVIEW | 23 | 23 |
| | fixed (patched) code at FAIL | 2 | **0** |
| test_fresh_cmdi (21: 12 vuln) | vulnerable caught at FAIL | **11** | 10 |
| | vulnerable caught at REVIEW | 11 | 11 |
| | false alarms at FAIL / REVIEW | 0 / 0 | 0 / 2 |
| test_mcp_new (161: 81 vuln) | macro PR-AUC | 0.743 | **0.803** |
| | vulnerable caught at FAIL / REVIEW | **42 / 63** | 36 / 55 |
| | false alarms at FAIL / REVIEW | 7 / 25 | **4 / 5** |
| wild, held-out half (12,159 functions, 22 repos) | functions at FAIL / REVIEW | 9.5% / 21.2% | **3.5% / 12.8%** |
| | repos with at least one FAIL | 20 of 22 | 18 of 22 |

v8.2's wild numbers on the same held-out half come from `stats_v83.json` (`v82_on_heldout_wild`). The 123 hard
negatives come from the other half, so this half is held out from v8.3's training.

## Against the gate (handoff/FINAL1_PLAN.md, Phase 2 step 4)
| Criterion | Result |
|---|---|
| Patched-code FAIL count drops | **pass** (test_v6 2 → 0; test_mcp_new fixed-at-FAIL 7 → 4) |
| Vulnerable FAIL count does not drop | **fail** (test_v6 23 → 21, test_fresh_cmdi 11 → 10, test_mcp_new 42 → 36) |
| Benign FAIL stays 0 | **pass** (test_v6 and test_fresh_cmdi: 0 at FAIL) |
| test_v6 / test_fresh_cmdi recall not lower | **fail at FAIL** (−2, −1); equal at REVIEW |
| Wild FAIL rate not higher | **pass** (9.5% → 3.5%) |

**v8.3 does not pass the gate as written.** It trades recall at the FAIL threshold for far fewer false alarms. The
three cmdi functions that drop out of FAIL score 0.57–0.70, so they go to REVIEW instead of being missed. v8.3's
per-class FAIL thresholds, tuned on out-of-fold scores, are stricter than v8.2's. cmdi went from 0.15 to 0.70
(raw scale) because v8.3's out-of-fold pool contains the 123 MCP hard negatives.

The end-to-end check (`eval/run_eval.js` → `replay.js` vs `run7gpu.md`) was not run. The kernel-level numbers already fail two criteria.

## Cross-validation (not comparable across versions)
v8.3's pool drops the 9 evaluation repos and adds the hard negatives, so its folds are harder. CV macro PR-AUC is
0.748 ± 0.004 vs v8.2's 0.773 ± 0.010. Out-of-fold vulnerable/fixed pair accuracy is 0.882 (1,157 pairs).
