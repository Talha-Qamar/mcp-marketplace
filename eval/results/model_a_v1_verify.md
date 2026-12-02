# Model A v1 verification (Final-1 Phase 1a)

2026-12-03, Apple M4 laptop (10 cores), CPU only, Model A venv Python 3.13, torch 2.15.0, transformers 4.57.1.
Model `model-a-v1`, artifact hash `sha256:05dd04d40c3faf5b349e6292c63737b820ae1080263f3f0e3387be79ed45c2a3` (= `analyzerPins.model_a`).

| Check | Command | Result |
|---|---|---|
| Unit tests | `cd model_a_service && .venv/bin/python -m unittest discover -s tests` | 16 run, OK, 1 skipped (`test_contract_schema`: jsonschema not installed; conformance below covers it) |
| Parity with Kaggle | `.venv/bin/python parity_check.py` | PASS: 240 texts, max abs diff 1.10e-05 (tolerance 1e-3) |
| Analyzer contract | `node scripts/conformance.js --url http://127.0.0.1:8703` | PASS (contract v1) |
| Adversarial cases | `npm run eval:adversarial` | x01–x08 all as expected; 32/32 overall (`baseline_final1.md`) |
| CPU latency | `ModelA().score_texts` over the first 60 parity texts (mean 339 chars) | 47 ms/description one at a time, 60 ms/description batched |

Latency is far below the 2 s/tool limit in the plan, so `model_a.py` needs no batching change.
(RESULTS_model_a_v1.md reported 4.3 s on a 2-core cloud machine.)
