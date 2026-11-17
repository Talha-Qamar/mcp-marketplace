# Model A hand-off (branch `feat/model-a`)

## Done (Talha)
- **Model A v1**: DeBERTa-v3-base, two heads (tool poisoning, PMA). Results on the locked held-out sets
  (REVIEW threshold): MCPTox held-out servers 100%; PMA test PMA 96.2% / poison 93.2%; held-out
  "promise" strategy 96.5%; OOD 92.0%. Wild repos: 0 FAIL, 1/24 REVIEW. TF-IDF baseline lower on every set.
- `model_a_service/`: HTTP service (port 8703, analyzer contract), self-test at start-up, truncation and
  tool-count limits go to REVIEW, override-phrase safety net (REVIEW only), tests (`tests/`),
  `parity_check.py` (local == Kaggle within 1e-3, measured 7e-6), `release.py`.
- Model A hash pinned in `src/mcpsecure/ruleset.json` (`analyzerPins.model_a`).
- New builtin analyzer `desc_capability` (A2): explicit "read-only / offline / no exec" claims checked
  against the handler code → `metadata_mismatch` at REVIEW. 0 findings on the 12 real tools in the
  harvest that make such claims; adversarial case `x08_false_readonly_claim`.
- Adversarial suite with Model A on: x01, x05, x06, x07 now pass (known_gap removed).
- Weights are not in git: see `model_a_service/README.md` (Weights).

## Still open on Talha's side
- v1.1 retrain (blunt injections, out-of-scope params) was running on Kaggle (`model-a-v11`); compare
  with v1 before switching. v1 stays the official result until then.
- Run `python -m unittest discover -s tests` and `node eval/run_adversarial.js` once on the Mac.

## Mustafa
- Model C (per Mid-1 Table 9.1).
- Policy rules for text threats: decide how `indicator_rule` and `metadata_mismatch` findings combine
  with model scores (currently REVIEW-only, never FAIL alone).

## Muhammad
- Integration/UI: show Model A evidence (`details.key_sentence`, `indicators`, `normalisation`) and the
  A2 findings in the scan report.
- Hand-written OOD test set for Model A (becomes the locked test for v1.1). Do not share it with the
  training side before evaluation.
- Re-run `npm test` and the adversarial suite after merging.
