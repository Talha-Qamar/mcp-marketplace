# Model card — Model C (verification model)

> **Status: the service is built; the model is not trained yet.**
> Every measured number below is marked `PENDING (Phase 3b/3c)` and must be filled from a file in
> the repo — `training/model_c/final_report.json` or `training/model_c/RESULTS_model_c_v1.md`.
> No number in this file may be written by hand. Until then the only thing that runs is the
> stand-in scorer, whose output is meaningless by construction.

| | |
|---|---|
| Version | `model-c-v1` (pending) |
| Backbone | `answerdotai/ModernBERT-base` (149.6M params) — **verified loading on the Kaggle T4 image**, 2026-12-03, transformers 5.20.2; fallback `microsoft/codebert-base` (124.6M) also loads |
| Task | binary: is this analyzer finding a true positive? |
| Head | one sigmoid, threat supplied as a prefix token |
| Serving | `model_c_service/`, port 8704, CPU, deterministic |
| Training env | Kaggle T4, 15.6 GB; torch 2.11.0+cu130, transformers 5.20.2 (measured by the `model-c-env-check` kernel, 2026-12-03) |
| Artifact hash | PENDING (`python model_c.py hash` after release) |
| Weights | PENDING — Kaggle output, sha256 recorded in `README.md` (Weights) |
| Training code | `training/model_c/` |
| Results | `training/model_c/RESULTS_model_c_v1.md` (PENDING) |
| Data | `training/model_c/DATASET_REPORT.md` (PENDING) |

## What it is for

Triage of REVIEW verdicts. It audits the findings that drove a REVIEW and tells a human reviewer
which ones it believes are real. It is **advisory**: it never changes a PASS/REVIEW/FAIL verdict,
and it emits no findings of its own. See `README.md` → "It never changes a verdict".

## What it is not for

- Not a threat detector. It never sees a server that was not already flagged.
- Not an auto-approver. `approve` is a recommendation to a human, not a verdict.
- Not a replacement for the taint analyzers. A deterministic proof of flow outranks it everywhere.
- Not a judge of anything it was given no evidence for: REVIEWs raised by coverage gaps, an
  unavailable analyzer or a runtime-built description are always `uncertain`.

## Independence from Models A and B

This is the claim the model exists to support, so it is worth stating precisely what backs it.

| | how it is enforced | where |
|---|---|---|
| Different backbone | ModernBERT-base; A is DeBERTa-v3, B is UniXcoder | `model_c_config.json` |
| Cannot echo the analyzer | the input carries no score, severity, analyzer id, summary or finding id | `textprep.build_input`, 7 tests |
| Disjoint data | dedupe by repo URL, commit SHA, normalised-code hash and word 5-gram Jaccard ≥ 0.8 against A's **and** B's training *and* test data; the builder fails if any overlap remains | `training/model_c/build_c_dataset.py` (PENDING) |
| No A-generated text | nothing from Qwen3-4B, SmolLM3-3B or Phi-4-mini; any generation uses another family and is disclosed | `DATASET_REPORT.md` (PENDING) |
| Grouped splits | by repository, 3 folds | PENDING |
| No label leak from fix commits | comments stripped from all code evidence | `textprep.strip_comments`, 11 tests |

One ablation **with** the analyzer score is trained and reported, to quantify what the model would
have gained by cheating. `include_score=True` deliberately changes the input format so an ablation
model cannot be served against production inputs by accident.

## Measured performance

PENDING (Phase 3c). The report must carry, from a file in the repo:

- per threat and per language: confirm precision/recall, reject accuracy, uncertain rate, ECE
- locked-test confirm precision — **gate: < 0.85 stops the phase and goes to the team lead**
- baselines: "always agree with the analyzer", "always uncertain", optional LLM-judge comparator
- bias checks: vulnerable vs its own fix (pairwise accuracy), identifier-renaming counterfactuals
  (prediction change ≤ 0.05), security-aware benign descriptions (false confirm rate), and the
  disagreement rate with the source analyzer on its known false positives — a model that rubber-
  stamps the analyzer has failed even if its headline accuracy is high

## Thresholds

`t_c` and `t_r` are fitted on out-of-fold scores, not on the locked test set:

- `t_c` so that out-of-fold confirm precision ≥ 0.90
- `t_r` so that out-of-fold reject NPV ≥ 0.90

Both live in `model_c_config.json` and are reported with the resulting uncertain rate. Because the
thresholds are fitted to the Kaggle scores, `parity_check.py` fails a release on any local score
that crosses one of them, even within the 1e-3 tolerance.

## Known limits

- **PMA coverage is expected to be thin.** The plan's fallback is explicit: if the preference-
  manipulation data does not come together in time, Model C returns `uncertain` for PMA and the
  report says so rather than reporting a number from a handful of examples.
- **Windowed evidence.** Long handlers are scored over at most 4 windows of 1024 tokens
  (stride 768), pooled by max. Measured on Model B's functions: 95.5% fit in a single 1024-token
  window and 1024x4 covers over 99%, so truncation affects well under 1% of code evidence.
  Evidence past that is not read. The window layout is shared with training via `textprep.windows`,
  and `max_len`/`stride` are recorded in `model_c_config.json` and in the parity fixture, so serving
  cannot silently drift from training. A CodeBERT fallback would revert to 512/384 (its position
  embeddings stop at 512) and lose that margin.
- **Comment stripping is best-effort for TS/JS.** Unlike Model B this service does not shell out to
  the TypeScript compiler, so a file that defeats the scanner keeps its comments and the row is
  recorded as not stripped rather than silently mangled.
- **It only scores findings that drove the REVIEW.** Findings the policy recorded as evidence only
  are not scored, so the UI will show no Model C opinion for them. That is deliberate: Model C
  answers for the basis of the REVIEW, not for everything every analyzer said.
- **Advisory by design.** If Model C is wrong, a human is still the one who approves or rejects.

## Licences

Every dataset used is listed with its licence in `training/model_c/DATASET_REPORT.md` (Form 13
disclosure). PENDING.
