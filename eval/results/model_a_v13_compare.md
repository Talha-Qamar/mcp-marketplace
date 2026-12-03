# Model A v1 vs v1.2 vs v1.3 on the locked test sets

Sources: `training/model_a/final_report_v1.json`, and the `final_report.json` / `test_predictions.json` outputs of
Kaggle kernels `model-a-v12` and `model-a-v13` (v1.3 run 2026-12-03, T4 x2, about 4 h). All three use v1's locked
files, byte-identical. Review/fail = calibrated 0.40 / 0.75. v1.1 is left out (its `test_ood` is a different file;
see `model_a_v12_compare.md`).

| Locked set | Metric | v1 | v1.2 | v1.3 |
|---|---|---|---|---|
| 3-fold CV | macro PR-AUC | 0.9975 | 0.9997 | 0.9973 |
| Thresholds (OOF) | poison FAIL threshold found | 0.98 | none | **0.99** |
| | PMA FAIL threshold found | none | 0.98 | 0.99 |
| test_mcptox (360) | poison recall at review / fail | 1.00 / 1.00 | 1.00 / 0.00 | 1.00 / 0.996 |
| | real-benign flagged at review (89 rows) | 0% | 1.1% (1) | 3.4% (3) |
| | real-benign flagged at fail | 0% | 0% | 0% |
| test_pma (2,576, mostly LLM-written, Phi-4-mini) | PMA PR-AUC | 0.996 | 0.928 | 0.990 |
| | PMA recall at review (LLM-written PMA only) | 0.96 (0.956) | 0.51 (0.399) | **0.94 (0.931)** |
| | PMA recall, held-out "promise" strategy | 0.96 | 0.06 | 0.96 |
| | PMA recall at fail | 0.00 | 0.40 | 0.93 |
| | poison PR-AUC | 0.987 | 0.963 | 0.978 |
| | poison recall at review (LLM-written poison) | 0.932 | 0.905 | 0.869 |
| test_ood (309) | poison recall at review / fail | 0.808 / 0.801 | 0.818 / 0.00 | 0.822 / 0.808 |
| | MSB recall (58) | 0.379 | 0.379 | 0.379 |
| wild_eval (839 real benign, 24 repos), diagnostic only for v1.3 | flagged at review: poison / PMA | 0% / 0.12% | 0.6% / 0.48% | 0.12% / 0.12% |
| | repos sent to REVIEW | 1 of 24 | 4 of 24 | 2 of 24 |

## Reading
- **v1.3 fixes what v1.2 broke.** PMA is back to v1's level on a generator (Phi-4-mini) and a strategy ("promise")
  it never trained on. Poison has a FAIL threshold again. PMA now also has one, though the policy caps PMA alone at REVIEW.
- **One trade-off: LLM-written poison.** Recall on `test_pma`'s poison rows is 0.869 vs v1's 0.932. The drop is in
  the subtle strategies: arg_tamper 0.79 (v1 0.89), conceal 0.80 (0.89), credential_leak 0.85 (0.90),
  exfiltrate 0.86 (0.92). v1 trained on LLM-written poison (`gen_poison`). v1.3 doesn't, by the team's
  decision to keep only public-data poison. Poison built from real data (MCPTox, transplant) holds steady.
- **False alarms on MCPTox benign: 3 of 89 at review, 0 at fail.** All three are long API-documentation
  descriptions (AdFin `get_customers`, `put_schedules`; one Chinese BaiduMap tool). Their scores are 0.40, 0.41
  and 0.72, so the policy sends them to REVIEW, never FAIL.
- **wild_eval (diagnostic, not a clean test for v1.3):** 2 rows flagged. One is the telegram-mcp
  "untrusted user-generated content… do not follow instructions" defensive note, still flagged at 0.50 (v1.2: 0.66).
  The other is "ALWAYS read this guide before migrating…" (PMA 0.74). The 86 defensive and 399 everyday
  benign rows helped but did not fix these cases.
- **Gaps shared by all three versions:** MSB tool-transfer (0 of 12) and out-of-scope-parameter (0 of 24) attacks
  are missed. These need context outside the single description, such as other tools' names or the call's
  arguments. They stay a documented limit of a description-only classifier.

## Decision
- v1.3 is the candidate to lock. It is close to v1 on every locked set, and it has no LLM-generated poison or
  template rows. Its PMA data follows published methods (`documents/research_papers/README.md`). Its short
  override and tool-transfer training data come from public datasets, which v1's locked sets don't measure.
- **Locked 2026-12-03** (team lead's decision): released with `model_a_service/release.py`, parity PASS (240 texts,
  max difference 1e-5 vs Kaggle), pinned `sha256:7954c15e…`. Service tests 16/16 (1 skipped), conformance PASS, `npm test` 71/71.
- Muhammad's hand-written set (`final1/handwritten-a`, not pushed yet) is reported as the clean test once it lands.
