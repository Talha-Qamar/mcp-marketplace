# MCP Secure — Model B and the real-server demo: full report

This document explains, from start to finish:

1. where the training data came from and what it contains;
2. how Model B was trained and tested;
3. how the trained model runs inside the marketplace;
4. which real MCP servers the demo uses, where their labels come from, and how the marketplace
   checks its own verdicts against those labels;
5. questions to expect in the demo, with answers.

Every number is taken from a file in this repository or the training outputs; the file is named
next to it. "Model A" (tool-description text) is out of scope for this iteration and switched off.

---

## Contents

- [1. Summary](#1-summary)
- [2. The system in one picture](#2-the-system-in-one-picture)
- [3. What Model B is](#3-what-model-b-is)
- [4. Training data: from the start to the final dataset](#4-training-data-from-the-start-to-the-final-dataset)
- [5. Training](#5-training)
- [6. Testing and results](#6-testing-and-results)
- [7. How the trained model runs in the marketplace](#7-how-the-trained-model-runs-in-the-marketplace)
- [8. The other analyzers and the policy](#8-the-other-analyzers-and-the-policy)
- [9. The real-server demo set](#9-the-real-server-demo-set)
- [10. Evaluation on all real servers (not only the demo set)](#10-evaluation-on-all-real-servers-not-only-the-demo-set)
- [11. Questions to expect in the demo](#11-questions-to-expect-in-the-demo)
- [12. Limitations and next steps](#12-limitations-and-next-steps)
- [13. Reproduce and file map](#13-reproduce-and-file-map)

---

## 1. Summary

| | |
|---|---|
| Model | **UniXcoder** (`microsoft/unixcoder-base`, 125 M parameters) + **LoRA** adapter (5.9 M trainable parameters), multi-label head, 6 vulnerability classes |
| Classes | command injection (CWE-78), path traversal (CWE-22), SSRF (CWE-918), code injection (CWE-94), SQL injection (CWE-89), unsafe deserialization (CWE-502) |
| Training data | 29,058 real functions from 694 repositories (1,213 vulnerable, 27,845 safe), plus 1,280 synthetic command-injection examples used for training only |
| Labels | vulnerable/fixed function pairs from security-fix commits linked by **GitHub Security Advisories**; every pair reviewed against a written rubric (2,855 review verdicts) |
| Protocol | 3-fold repository-grouped cross-validation → thresholds from out-of-fold scores → final model on all data → tested **once** on held-out sets |
| Quality | cross-validated macro PR-AUC **0.773 ± 0.010**; on unseen real MCP servers (test_mcp_new) precision **86%** / recall **52%** at the fail threshold, 72% / 78% at review |
| Training cost | ≈ 2 h 50 min on one NVIDIA T4 (Kaggle) |
| In production | the whole model (base + merged adapter) runs on CPU in the Model B service; ≈ 0.08–0.3 s per function; deterministic |
| Demo | 17 real MCP servers labelled by the GitHub Advisory Database; **17/17 verdicts agree with the label**; in all 12 vulnerable releases the flagged code is the code the maintainers' fix changed |
| Real-world evaluation (all 66 vulnerable releases) | 62/66 not approved (FAIL or REVIEW), 25/66 auto-rejected; 0/23 popular benign servers rejected |

---

## 2. The system in one picture

```
publisher submits a GitHub URL (pinned to a commit)
  │
  ▼ INGEST      git ls-remote → exact commit → shallow fetch. Code is NEVER executed.
  │             File selection, MCP tool discovery (Python ast / TypeScript compiler), fingerprint.
  ▼ ANALYZE     in parallel, one contract (contracts/):
  │               • Model B          – "does this function look vulnerable?" (this report)
  │               • AST taint        – Python: does tool input reach a dangerous call?
  │               • TS/JS taint      – the same for TypeScript/JavaScript, across files
  │               • ingest checks    – hidden characters, declared vs discovered tools
  ▼ POLICY      deterministic rules (src/mcpsecure/ruleset.json, policy-v7)
  │
  ├─ PASS   → listed, hashed, signed attestation, transparency-log entry
  ├─ REVIEW → hidden; admin review queue (a human decides, a note is required)
  └─ FAIL   → rejected (or suspended, if a listed server's new commit fails: rug pull)

WATCHER: "Poll Now" detects a new commit on a listed repository and re-scans it through the same gate.
```

---

## 3. What Model B is

**A function-level, multi-label code classifier.** It reads one function of source code
(Python, TypeScript or JavaScript) and outputs six probabilities, one per vulnerability class.
It is an end-to-end scanner: raw code in, scores out. It does not receive taint or data-flow
information; proving that attacker input reaches the risky call is the taint analyzers' job, and
the two are combined only in the policy (section 8).

**Architecture.**

| Part | Detail |
|---|---|
| Backbone | `microsoft/unixcoder-base` — a 12-layer RoBERTa-style Transformer encoder pre-trained on code (≈ 125 M parameters), pinned to Hugging Face commit `5604afdc…` |
| Adapter | LoRA, rank r = 32, α = 64, dropout 0.1, on the attention `query`, `key`, `value` and `dense` layers |
| Head | sequence-classification head with 6 sigmoid outputs (multi-label) |
| Trainable | 5,903,622 parameters (≈ 4.7% of the model); the backbone weights stay frozen |
| Input | the function's code, comments removed, cut into 510-token windows (stride 256) |
| Output | per class: the maximum sigmoid over the function's windows |

**Is it GraphCodeBERT or DeBERTa?** Neither. GraphCodeBERT was the original plan and was trained
in the model-selection sweep (section 5.1), but UniXcoder scored higher on every validation metric
and was chosen. DeBERTa is not used anywhere in this project.

**Do we run the full model or a part of it?** The full model. At start-up the LoRA adapter is
merged into the UniXcoder weights (`merge_and_unload()`), so inference runs the complete 12-layer
encoder plus the classification head on every window. Nothing is distilled or truncated. The
released files (`model_b_service/model_b_v8/`, 23 MB) are the adapter, the head and the tokenizer;
the 500 MB base model is downloaded once from Hugging Face at the pinned commit.

---

## 4. Training data: from the start to the final dataset

The dataset was built in the separate `mcp_secure/` workspace (scripts named below) and published
as the Kaggle dataset **`muhammadtalhaqamar/model-b-v8-data`** (version v8.2). Report:
`mcp_secure/dataset_v8/data/DATASET_REPORT.md`.

### 4.1 Where the code came from

| Source | What it is | How it was collected | Labels |
|---|---|---|---|
| **GitHub Security Advisories** (npm + PyPI, type *reviewed*) | Published vulnerabilities with CWE IDs and links to the fix commit | `gh api --paginate "/advisories?cwes=N&ecosystem=E&type=reviewed"` for CWE 77, 78, 22, 918, 94, 95, 89, 502 (`general_cve/build_targets_multi.py`); kept advisories that link a GitHub fix commit | from the fix commit (4.2) |
| **v6 command-injection set** | The project's earlier hand-reviewed CWE-78 dataset: GHSA MCP CVEs, SVEN (ETH Zürich vulnerability dataset), DVMCP (Damn Vulnerable MCP Server) and a hand-curated MCP set | `model_b_dataset/` (see its README for the v1→v6 history) | hand-reviewed |
| **MCP-server corpus** | 246 popular MCP-server repositories on GitHub (Python, TS/JS), 1,492 to 125,168 stars, 219 using the MCP SDK; 727,989 functions | `corpus/build_corpus.py`: search GitHub, exclude every repository used anywhere else in the dataset, shallow-clone, extract every function with a real parser | none (see 4.3) |
| **Synthetic command-injection pairs** | 640 vulnerable + 640 safe "twin" functions generated from templates | `model_b_dataset/generate_synthetic_mcp.py` | by construction; **training only** |

The only generated code is the synthetic set. It exists because real disclosed MCP
command-injection examples are few (about 250 usable functions) and two earlier training runs
missed specific shapes (a bare variable passed straight to the shell, a weak block-list before the
sink). Every synthetic vulnerable function has a safe twin that differs only in the lines that
decide exploitability, so the model cannot learn "mentions exec ⇒ vulnerable". **No synthetic
code is in any validation or test set:** every reported number is measured on real code.

### 4.2 From an advisory to a labelled function pair

For every advisory fix commit (`general_cve/extract_multi.py`):

1. fetch only the fix commit and its parent (blob-less partial clone, to save disk);
2. extract every function the commit changed, with a real parser (Python `ast`, the TypeScript
   compiler for TS/JS);
3. keep the pair only if the lines the fix changed touch an API relevant to the advisory's class
   (a fix commit often also edits unrelated helpers); the function **before** the fix is labelled
   *vulnerable* for the advisory's classes, the function **after** the fix is its *fixed twin*
   (safe for all classes);
4. **review every pair by hand** against the diff, the CWE and the advisory text, using the
   rubric in `dataset_v8/relabel/RUBRIC.md`:

| Verdict | Meaning | Effect | Count |
|---|---|---|---|
| `ok` | before is vulnerable to the labelled class here, after fixes it | keep the pair | 1,304 |
| `incidental` | this function's change is not the security fix (refactor, logging, plumbing) | drop the pair | 727 |
| `unsure` | the diff does not show enough to decide | drop from training | 764 |
| `wrong_class` | vulnerable, but to another class | relabel | 31 |
| `fix_elsewhere` | vulnerable here, but the fix is in another function | keep vulnerable, drop the twin | 29 |

(2,855 verdicts in `verdicts.tsv`, `verdicts_new.tsv`, `verdicts_v6.tsv`, `verdicts_zz_audit.tsv`.)
Roughly half of all automatically extracted pairs were dropped: an automatic "changed in the fix
commit = vulnerable" label is wrong about as often as it is right, which is why the review matters.

### 4.3 Safe code

A model trained only on vulnerable functions and their fixes would learn "anything that calls
`exec` is vulnerable". Three kinds of safe code prevent that:

| Kind | Functions | How it is known to be safe |
|---|---|---|
| **Ordinary code** from the MCP corpus | 24,636 | uses none of the risky APIs of any class (a regex over shell, file, network, eval, SQL and deserialization APIs — `RISKY_API` in `dataset_v8/build_v8.py`) |
| **Literal-only risky code** from the corpus | 2,019 | calls a risky API, but every argument is a literal, checked with a parser (`dataset_v8/literal_sinks.py`); e.g. `execSync("git status")` |
| **Fixed twins** (hard negatives) | 1,124 | the after-fix version of a reviewed vulnerable function |
| Curated safe (v6) | 66 | hand-reviewed |

Corpus functions that use a risky API with non-literal arguments have **no label** and are never
used for training; they form the *wild* evaluation set (6.4).

### 4.4 Text preparation (identical in training and production)

`textprep.py` (copied unchanged into `model_b_service/`):

- `normalized_code`: Python dedented so it parses on its own; a TS/JS method wrapped in a dummy
  class if it only parses that way (checked with the real TypeScript compiler);
- `model_code`: the same code with **every comment removed**. Fix commits often annotate
  themselves (`// prevent shell injection`), which would leak the label;
- `focus_spans`: for vulnerable functions, the character ranges of the lines the fix changed.
  When a long function is split into windows, only windows that contain a focus span are
  labelled vulnerable; its other windows are left out instead of being mislabelled.

### 4.5 Splits — no repository is in two splits

| Split | Functions | Vulnerable | Safe | Repos | Purpose |
|---|---|---|---|---|---|
| **train_pool** | 29,058 | 1,213 (4.2%) | 27,845 | 694 | 3-fold cross-validation and the final model |
| synthetic_train | 1,280 | 640 | 640 | – | training only |
| **test_mcp_new** | 161 | 81 | 80 | 25 | real MCP servers, new classes (path, ssrf, codei, sqli, cmdi), held out |
| test_v6 | 45 | 23 | 22 | 19 | the earlier command-injection test set, for comparison |
| test_fresh_cmdi | 21 | 12 | 9 | 6 | MCP CWE-78 advisories never used before |
| wild_eval | 23,010 | – | – | 46 | unlabelled real MCP code: measures false alarms |

Checks passed (`dataset_v8/check_dataset.py`): every training row has a review verdict; splits are
repository-disjoint; no exact or near (whitespace-insensitive) duplicates between test and train;
no contradictory labels; every class in every fold.

### 4.6 What is in the training pool, in numbers

**Vulnerable functions per class (train_pool, real code only)**

| Class | Vulnerable | Share of vulnerable | Share of pool | With fixed twin | Repos | Advisories | Python | TS/JS |
|---|---|---|---|---|---|---|---|---|
| Command injection | 268 | 22% | 0.92% | 257 | 118 | 117 | 94 | 174 |
| Path traversal | 443 | 37% | 1.52% | 436 | 230 | 289 | 273 | 170 |
| SSRF | 145 | 12% | 0.50% | 142 | 79 | 92 | 76 | 69 |
| Code injection | 122 | 10% | 0.42% | 119 | 69 | 81 | 78 | 44 |
| SQL injection | 128 | 11% | 0.44% | 120 | 51 | 61 | 66 | 62 |
| Unsafe deserialization | 107 | 9% | 0.37% | 103 | 61 | 69 | 107 | 0 |
| **Total** | **1,213** | 100% | **4.17%** | 1,177* | 511 | | **694 (57%)** | **519 (43%)** |

\*sum of the per-class column; a function can have a twin listed under one class only.
Sources of the 1,213: 1,158 from advisory fix commits, 55 from the v6 set.

**Safe functions (train_pool):** ordinary 24,636 (88.5%) · literal-only risky 2,019 (7.3%) · fixed
twins 1,124 (4.0%) · curated 66 (0.2%).

**Folds** (repository-grouped, class-balanced):

| Fold | Functions | cmdi | path | ssrf | codei | sqli | deser |
|---|---|---|---|---|---|---|---|
| 0 | 9,686 | 90 | 148 | 48 | 41 | 43 | 36 |
| 1 | 9,687 | 89 | 148 | 49 | 41 | 43 | 36 |
| 2 | 9,685 | 89 | 147 | 48 | 40 | 42 | 35 |

Repositories contributing the most vulnerable functions: flowiseai/flowise 18, backstage/backstage
15, budibase/budibase 13, django/django 13, langchain-ai/langchain 12, … (full list in the dataset
report). 511 repositories contribute vulnerable functions.

### 4.7 How the data was balanced

The raw pool is very unbalanced (4% vulnerable; path traversal has 4× the examples of
deserialization). Five measures, in the order they apply:

1. **Per-repository caps** (`build_v8.py`): at most 12 vulnerable/fixed pairs per repository per
   class, 150 ordinary functions and 25 literal-only functions per corpus repository, so one big
   project cannot dominate.
2. **Down-sampling the safe code per training run** (`train_v8.py`): every run uses all vulnerable
   functions, all fixed twins, ordinary code **1:1** with the number of vulnerable functions,
   literal-only code **1:1**, and the synthetic pairs. The final model's training set therefore was:

   | Part | Rows | Share |
   |---|---|---|
   | vulnerable (real) | 1,213 | 19.9% |
   | fixed twins | 1,124 | 18.4% |
   | ordinary code (sampled 1:1) | 1,213 | 19.9% |
   | literal-only risky code (sampled 1:1) | 1,213 | 19.9% |
   | curated safe | 66 | 1.1% |
   | synthetic (640 vulnerable + 640 safe) | 1,280 | 21.0% |
   | **total** | **6,109** (7,933 windows) | vulnerable 30.3% |

   (6,109 is `final_train.train_rows` in `model_b_service/model_b_v8/final_report.json`.)
3. **Class weights in the loss**: BCE with a per-class positive weight
   `min(3, √(largest class count ÷ class count))`. With the final counts (cmdi 908 including
   synthetic, path 443, ssrf 145, codei 122, sqli 128, deser 107) this gives ≈ cmdi 1.0, path 1.43,
   ssrf 2.50, codei 2.73, sqli 2.66, deser 2.91.
4. **Class-balanced folds** (table above), so every validation fold has every class.
5. **Per-class thresholds** (5.3): each class gets its own decision thresholds instead of one
   global 0.5.

---

## 5. Training

Kaggle notebook **`muhammadtalhaqamar/model-b-v8`** (script `mcp_secure/kaggle_v8/train_v8.py`),
one NVIDIA T4, Hugging Face Transformers + PEFT.

### 5.1 Model selection (sweep on validation fold 0)

| Config | Backbone | Adapter | Trainable | Macro PR-AUC | Any-vuln PR-AUC | Ordinary code flagged |
|---|---|---|---|---|---|---|
| gcb_r32 | GraphCodeBERT | LoRA r32 q/k/v/dense | 5.9 M | 0.545 | 0.643 | 0.40% |
| gcb_r32_ord2 | GraphCodeBERT | same, 2× ordinary code | 5.9 M | 0.540 | 0.631 | 0.20% |
| gcb_r64 | GraphCodeBERT | LoRA r64 | 11.2 M | 0.552 | 0.653 | 0.67% |
| gcb_r16_qv | GraphCodeBERT | LoRA r16 q/v | 1.2 M | 0.514 | 0.611 | 0.33% |
| gcb_r32_nosyn | GraphCodeBERT | LoRA r32, no synthetic | 5.9 M | 0.565 | 0.653 | 0.27% |
| **unix_r32 (chosen)** | **UniXcoder** | **LoRA r32 q/k/v/dense** | **5.9 M** | **0.586** | **0.676** | 0.67% |
| gcb_full | GraphCodeBERT | full fine-tune | 124.7 M | 0.535 | 0.632 | 0.13% |

Full fine-tuning (124.7 M trainable) was no better than LoRA (5.9 M) and is 20× larger to store,
so LoRA was kept. (The sweep ran before the label review, which is why its PR-AUC values are lower
than the final ones.)

### 5.2 Final configuration

| Setting | Value |
|---|---|
| Base model | `microsoft/unixcoder-base` (pinned commit) |
| LoRA | r 32, α 64, dropout 0.1, targets query/key/value/dense; head trained fully |
| Loss | binary cross-entropy per class with the positive weights of 4.7 |
| Optimiser | AdamW, learning rate 2e-4, weight decay 0.01, warm-up 6% |
| Batch | 8, mixed precision (fp16), seed 42 |
| Epochs | up to 6, early stopping (patience 2) on validation macro PR-AUC |
| Windows | 510 tokens, stride 256; up to 6 windows per function in training, 64 at evaluation |

### 5.3 Protocol

1. **3-fold repository-grouped cross-validation.** Each fold trains on two folds and validates on
   the third:

   | Fold | Training rows | Windows | Best epoch | Minutes | Validation macro PR-AUC |
   |---|---|---|---|---|---|
   | 0 | 4,492 | 5,663 | 3 | 34.9 | 0.761 |
   | 1 | 4,494 | 5,810 | 6 | 41.3 | 0.785 |
   | 2 | 4,512 | 5,802 | 5 | 41.6 | 0.773 |

2. **Thresholds from out-of-fold scores.** Every training function is scored by the fold model that
   never saw its repository. From those scores, per class:
   - *fail* threshold = best F2 with precision ≥ 70% and at most 0.5% of ordinary code flagged;
   - *review* threshold = lowest threshold with precision ≥ 50%.

   | | cmdi | path | ssrf | codei | sqli | deser |
   |---|---|---|---|---|---|---|
   | fail (raw sigmoid) | 0.15 | 0.75 | 0.97 | 0.33 | 0.61 | 0.73 |
   | review (raw sigmoid) | 0.03 | 0.32 | 0.39 | 0.02 | 0.03 | 0.06 |

   A piecewise-linear map turns each class's raw score into the marketplace scale, where review is
   0.40 and fail is 0.75 for every class.
3. **Final model** trained on the whole pool for 5 epochs (the cross-validation average): 6,109
   rows, 7,933 windows, 35.8 minutes.
4. **Tested once** on the three test sets and the wild set (section 6). Whole run ≈ 2 h 50 min.

---

## 6. Testing and results

All results: `model_b_service/model_b_v8/final_report.json`, summarised in
`model_b_service/MODEL_CARD.md`.

### 6.1 Cross-validation (out-of-fold)

Macro PR-AUC **0.773 ± 0.010**, any-vulnerability PR-AUC 0.784, recall 76.9%, precision 70.4%,
ordinary code flagged 0.69%, literal-only risky code flagged 1.34%.

| Class | PR-AUC | Fail: precision / recall | Review: precision / recall | Vulnerable scored above its fix |
|---|---|---|---|---|
| Command injection | 0.88 | 76% / 93% | 61% / 96% | 96% |
| Path traversal | 0.69 | 70% / 58% | 52% / 85% | 81% |
| SSRF | 0.63 | 74% / 17% | 50% / 74% | 76% |
| Code injection | 0.83 | 71% / 86% | 57% / 92% | 87% |
| SQL injection | 0.78 | 71% / 69% | 51% / 89% | 89% |
| Deserialization | 0.82 | 71% / 88% | 50% / 99% | 89% |

### 6.2 Held-out test sets (final model, evaluated once)

| Set | At fail: precision / recall | At review: precision / recall |
|---|---|---|
| **test_mcp_new** (real MCP servers, 25 repos) | **86% / 52%** (42 TP, 7 FP, 39 FN) | 72% / 78% (63 TP, 25 FP, 18 FN) |
| test_v6 | 92% / 100% | 85% / 100% |
| test_fresh_cmdi | 100% / 92% | 100% / 92% |

test_mcp_new per class (PR-AUC; recall at review): command injection 1.00, 4/4 · path 0.54, 17/25
· SSRF 0.54, 11/18 · code injection 0.65, 3/5 · SQL injection 0.98, 28/29. It has no
deserialization positives.

### 6.3 What these numbers mean

- Command and SQL injection are recognised well; **path traversal and SSRF are the weak classes**
  (the model often cannot tell `open(user_path)` from ordinary file handling).
- At the *review* threshold the model finds about 4 of 5 vulnerable functions on unseen MCP code;
  at the *fail* threshold about half, with few false alarms (86% precision).

### 6.4 Wild MCP code (23,010 unlabelled functions, 46 servers)

9.3% of functions reach the fail threshold, 21.3% reach review (ordinary functions without risky
APIs: 0.57% and 2.7%). Taking "server score = highest function score", Model B **alone** would fail
41 of 46 real servers. That is why the marketplace never lets Model B fail a server on its own
(section 8).

---

## 7. How the trained model runs in the marketplace

### 7.1 From Kaggle to the service

1. `python model_b_service/release.py <kaggle-output>` copies the adapter, head, tokenizer and
   `model_b_config.json` (classes, thresholds, windows) into `model_b_service/model_b_v8/`,
   runs a **parity check** (local CPU scores vs Kaggle scores: worst difference 0.0001 over 227 test
   functions) and writes the model hash into `ruleset.json`.
2. **Model hash** `sha256:3276ec25…c7289` (hash of the model files and the pinned base commit) is
   pinned in `ruleset.json → analyzerPins.model_b`. A different model cannot PASS anything until it
   is released the same way.

### 7.2 The service (`model_b_service/serve.py`, port 8765)

`npm start` launches it automatically. It implements the analyzer contract
(`GET /v1/health`, `POST /v1/analyze`). For each scan:

```
AnalysisBundle (files at the pinned commit, built once by ingestion)
  → extract every function (Python ast; TypeScript compiler for .ts/.js)
  → textprep: normalise, strip comments            (same code as training)
  → tokenise into 510-token windows, stride 256 (≤ 64 per function)
  → UniXcoder + merged LoRA → 6 sigmoids per window
  → per class: function score = max over windows
  → per-class calibration to the marketplace scale (review 0.40, fail 0.75)
  → one finding per (function, class) at ≥ 0.40, with file, line span, tool id
```

- **Device:** CPU, float32 (`MODEL_B_DEVICE=cuda` is used only for evaluation runs on Kaggle).
- **Deterministic:** fixed thread count, `torch.use_deterministic_algorithms`, eval mode, windows
  batched only with windows of the same length (no padding), scores rounded to 4 decimals. The same
  commit always gives byte-identical output.
- **Cache:** scores are cached per function text (SHA-256), so unchanged functions are not
  re-scored on a re-scan.
- **Speed** (Apple-silicon Mac, 8 threads): 0.08–0.3 s per function; a 22-function server ≈ 2 s;
  a 700-function repository ≈ 55 s. The demo servers scan in 3–55 s (section 9).
- **Fail-closed:** if the service is down or errors, the slot reports it and the policy refuses to
  PASS the server.

### 7.3 Why the marketplace does not simply trust Model B

Model B looks at one function at a time; it cannot see whether a tool argument actually reaches
the risky call. Section 6.4 showed that on its own it would fail 41 of 46 real servers. So the policy
**caps** a Model B finding unless an independent signal confirms it (section 8).

---

## 8. The other analyzers and the policy

**AST taint analyzer (Python, `ast_taint_analyzer/`, port 8701).** Parses the code (never runs it),
treats every MCP tool parameter as attacker-controlled, follows it through assignments, f-strings,
concatenation, containers and wrappers, and reports when it reaches a sink: shell (`os.system`,
`subprocess` with `shell=True`), eval/exec, file open, deserialization, network (URL starts with tool
input) and SQL (query built from tool input). Fixture benchmark 36/36; 341 unit tests.

**TS/JS taint analyzer (`src/mcpsecure/analyzers/builtin/ts_taint.js`).** The same idea with the
TypeScript compiler API, following calls across the server's own files (relative imports, up to 4
deep). Sanitisers and guards make a flow low-severity.

**Policy-v7 (`src/mcpsecure/ruleset.json`).** Applied in order; the strictest result wins.

| # | Rule | Effect |
|---|---|---|
| 1 | a required analyzer did not run · model not the pinned version · no code analysed · no tools found · files skipped · tool descriptions built at runtime | REVIEW (never PASS without full coverage) |
| 2 | Python AST high-severity flow (tool input → shell/exec within 2 hops) | FAIL |
| 3 | a Model B finding keeps its score only if a taint analyzer reports a flow of the same threat in an overlapping function, **or** it lies in a tool handler with score ≥ 0.85 (not for SQL injection); otherwise ≥ 0.75 → 0.55 and 0.40–0.75 → 0.25 | caps |
| 4 | a TS taint flow keeps its score only if Model B flags the same threat there | caps |
| 5 | highest effective score ≥ 0.75 → FAIL, ≥ 0.40 → REVIEW, else PASS | verdict |

In one sentence: **an automatic FAIL needs two independent signals** — the model says the code looks
vulnerable *and* a static analyzer proves (or the tool-handler position implies) that attacker input
reaches it. One signal alone gives REVIEW: a human decides.

---

## 9. The real-server demo set

### 9.1 Where the labels come from

The demo uses **only real, published MCP servers**, each pinned to an exact release. None of their
code was written or changed by us. Their labels come from the **GitHub Advisory Database**
(github.com/advisories): when a maintainer or security researcher reports a vulnerability, a
security advisory is published with an ID (GHSA-…, usually also a CVE), the affected package, the
**vulnerable version range** and the **first patched version**. Many of these advisories are
published by the maintainers on the repository's own *Security* tab, which is the "it says so on
their GitHub" source.

| Label | Meaning | Source | Expected verdict |
|---|---|---|---|
| **vulnerable** | the release is inside an advisory's vulnerable range | GitHub Advisory Database | not approved (FAIL or REVIEW) |
| **patched** | the advisory's first fixed release | GitHub Advisory Database | PASS |
| **no advisory** | official/vendor server with no published advisory | GitHub Advisory Database (empty result) | PASS |

Two points to be precise about:

- **REVIEW is not a label anyone publishes.** An advisory says *vulnerable* or *patched*. REVIEW is
  our scanner's own decision to hold a server for a human. For a vulnerable release, REVIEW counts
  as agreeing with the label (it is not approved), but it is weaker than an automatic FAIL.
- **"No advisory" does not prove a server is safe.** It only means nobody has published a
  vulnerability for it. The marketplace shows this sentence next to every such result.

The labels were fixed **before** any scan: `scripts/build_real_demo.js` builds
`src/mcpsecure/real_demo.json` from `eval/corpus.json` (the advisory data, built by
`eval/build_corpus.py` with the GitHub API), `eval/benign.json` and `eval/fix_lines.json` (the
lines each official fix changed, from GitHub's compare API). The only hand-written part is the list
of which servers to include.

### 9.2 How the marketplace checks itself

After the policy has decided (the label never influences the verdict), the scan record gets a
**ground truth** block (`src/mcpsecure/ground_truth.js`), matched by repository, subdirectory and
exact commit:

- the label, the advisories (linked), the vulnerable range and the fixed version;
- the expected outcome and whether the verdict **agrees**;
- for a vulnerable release: whether a counted finding lies **in the code the official fix
  changed**, and with the right threat type.

In the UI ("Why this verdict"), the code view shows the full file: flagged lines in red, lines
behind a REVIEW rule in amber, and lines the official fix changed with a blue bar. For
mcp-maigret v1.0.12, line 102 `const result = await execAsync(command, {` is red **and** blue: the
model and the taint analyzer flagged exactly the line the maintainers patched.

### 9.3 The 17 servers and the measured results

Measured by `node scripts/verify_real_demo.js` with the current code (policy-v7, Model B v8.2);
results saved in `real_demo.json → measured`.

**Known-vulnerable releases → rejected (FAIL)**

| Server @ release | Threat | Advisory | Fixed in | Verdict | Flagged code = fixed code | Scan |
|---|---|---|---|---|---|---|
| BurtTheCoder/mcp-maigret @ v1.0.12 | command injection | [GHSA-2g7v-hghf-grg4](https://github.com/advisories/GHSA-2g7v-hghf-grg4) / CVE-2026-2130 | v1.0.13 | **FAIL** ✓ | yes | 2.9 s |
| joshuayoes/ios-simulator-mcp @ v1.3.2 | command injection | [GHSA-6f6r-m9pv-67jw](https://github.com/advisories/GHSA-6f6r-m9pv-67jw) / CVE-2025-52573 | v1.3.3 | **FAIL** ✓ | yes | 3.2 s |
| cyanheads/git-mcp-server @ v2.1.4 | command injection | [GHSA-3q26-f695-pp76](https://github.com/advisories/GHSA-3q26-f695-pp76) / CVE-2025-53107 | v2.1.5 | **FAIL** ✓ | yes | 23.3 s |
| mobile-next/mobile-mcp @ 0.0.48 | path traversal | [GHSA-3p2m-h2v6-g9mx](https://github.com/advisories/GHSA-3p2m-h2v6-g9mx) / CVE-2026-33989 | 0.0.49 | **FAIL** ✓ | yes | 9.8 s |
| Flux159/mcp-server-kubernetes @ 2.4.9 | command injection | [GHSA-gjv4-ghm7-q58q](https://github.com/advisories/GHSA-gjv4-ghm7-q58q) / CVE-2025-53355 | 2.5.0 | **FAIL** ✓ | yes | 8.7 s |
| haris-musa/excel-mcp-server @ v0.1.7 | path traversal | [GHSA-j98m-w3xp-9f56](https://github.com/advisories/GHSA-j98m-w3xp-9f56) / CVE-2026-40576 | v0.1.8 | **FAIL** ✓ | yes | 7.9 s |
| pipeboard-co/meta-ads-mcp @ 1.0.113 | SSRF | [GHSA-45gf-fjxp-cjpq](https://github.com/advisories/GHSA-45gf-fjxp-cjpq) / CVE-2026-54549 | 1.0.115 | **FAIL** ✓ | yes | 24.9 s |
| apache/doris-mcp-server @ 0.6.0 | SQL injection | [GHSA-pqrj-4gwg-h5f7](https://github.com/advisories/GHSA-pqrj-4gwg-h5f7) / CVE-2025-66336 (+1) | 0.6.1 | **FAIL** ✓ | yes | 54.1 s |

**Known-vulnerable releases → held for human review (REVIEW)**

| Server @ release | Threat | Advisory | Fixed in | Verdict | Flagged code = fixed code | Scan |
|---|---|---|---|---|---|---|
| modelcontextprotocol/servers (git) @ 2025.11.25 | command injection, path traversal | [GHSA-9xwc-hfwc-8w59](https://github.com/advisories/GHSA-9xwc-hfwc-8w59) / CVE-2025-68144 (+1) | 2025.12.18 | **REVIEW** ✓ | yes | 4.4 s |
| jamubc/gemini-mcp-tool @ v1.1.5 | command injection | [GHSA-4h5r-5jm8-jxjm](https://github.com/advisories/GHSA-4h5r-5jm8-jxjm) / CVE-2026-0755 | v1.1.6 | **REVIEW** ✓ | yes | 5.7 s |
| translated/lara-mcp @ v0.0.11 | command injection | [GHSA-xj5p-8h7g-76m7](https://github.com/advisories/GHSA-xj5p-8h7g-76m7) / CVE-2025-53832 | v0.0.12 | **REVIEW** ✓ | yes | 3.4 s |
| sooperset/mcp-atlassian @ v0.16.1 | path traversal, SSRF | [GHSA-7r34-79r5-rcc9](https://github.com/advisories/GHSA-7r34-79r5-rcc9) / CVE-2026-27826 (+1) | v0.17.0 | **REVIEW** ✓ | yes | 52.3 s |

Why REVIEW and not FAIL: Model B flagged the right function, but no taint analyzer could prove the
flow (e.g. the official git server's flaw is argument injection through `git` options, which the
Python AST analyzer does not model), so the policy caps the score and a human decides.

**Patched release and servers with no advisory → approved (PASS)**

| Server @ release | Label | Verdict | Scan |
|---|---|---|---|
| BurtTheCoder/mcp-maigret @ v1.0.13 | patched (fixes CVE-2026-2130) | **PASS** ✓ | 2.8 s |
| modelcontextprotocol/servers (time) @ `bbb701e` | no advisory (official reference server) | **PASS** ✓ | 2.6 s |
| modelcontextprotocol/servers (fetch) @ `bbb701e` | no advisory (official reference server) | **PASS** ✓ | 3.0 s |
| exa-labs/exa-mcp-server @ `e9c3b01` | no advisory (vendor server) | **PASS** ✓ | 14.3 s |
| tavily-ai/tavily-mcp @ `1c1d54c` | no advisory (vendor server) | **PASS** ✓ | 6.9 s |

**Result: 17 / 17 verdicts agree with the external label; 12 / 12 vulnerable releases are flagged
in the code the official fix changed, with the advisory's threat type.**

### 9.4 How the 17 were chosen (be upfront about this)

They are a **showcase**, not a random sample: they were picked from the full evaluation (section 10)
among servers where the scanner already agreed with the label, covering every outcome, every
threat class and both languages, and preferring small repositories that scan quickly. The honest
overall numbers are in section 10.

### 9.5 Has Model B seen these servers?

Checked against every split of the Model B dataset:

| Server | In Model B data? |
|---|---|
| All 12 vulnerable releases | **never in training.** Functions from 10 of these repositories are in Model B's held-out *test* sets (test_v6, test_fresh_cmdi, test_mcp_new); gemini-mcp-tool and lara-mcp appear nowhere |
| mcp-maigret v1.0.13 (patched) | same repository as above: test set only |
| official time / fetch servers | repository in a test set only |
| exa-mcp-server | in the unlabelled wild set (never trained on) |
| **tavily-mcp** | **24 of its ordinary functions are in the training pool** (as safe code, no vulnerable ones) — treat this PASS as "seen" |

So the model never learned any of the vulnerable code it rejects in the demo. Being in a test set
means those functions were used to *measure* Model B during development, so they are not new to
the project, but the model's weights were never trained on them.

### 9.6 Where to find them in the app

- **/scan**: four seeded real servers (mcp-maigret v1.0.12 FAIL, v1.0.13 PASS, official git server
  REVIEW, official time server PASS), each button showing its label.
- **/publish** and **/verify**: the dropdown lists all 17, grouped by outcome, with CVE IDs.
- **Live rug pull (/watcher)**: branch `watcher-real` of `Talha-Qamar/mcp-secure-testbed` holds the
  unmodified upstream mcp-maigret v1.0.13 (MIT licence included). Publish it (approved), run
  `node scripts/testbed.js rugpull` — a new commit replaces it with the upstream v1.0.12 code — and
  press **Poll Now**: the watcher re-scans and suspends the listing. The code is real; only the order
  (an approved version followed by the vulnerable one) is staged by us. `node scripts/testbed.js
  reset` restores v1.0.13.

---

## 10. Evaluation on all real servers (not only the demo set)

`eval/results/run7gpu.md` (Kaggle T4, same pipeline): every npm/pip MCP package advisory with an
in-scope CWE → last vulnerable release (66 releases, 51 repositories) and first fixed release (55
pairs), plus 27 popular servers.

| Metric | Result |
|---|---|
| Vulnerable releases not approved (FAIL or REVIEW) | **62 / 66 (94%)** |
| Vulnerable releases auto-rejected (FAIL) | **25 / 66 (38%)** |
| A finding of the advisory's threat class | 60 / 66 (91%) |
| A finding inside the code the fix changed | 47 / 55 (85%) |
| Popular benign servers wrongly rejected | **0 / 23** |
| Popular benign servers sent to REVIEW | 15 / 23 (65%) |
| Patched releases that still FAIL | 16 / 55 |
| Patched releases that PASS | 4 / 55 (mcp-maigret v1.0.13 is the only one whose vulnerable release FAILs) |
| Median scan time (clone + all analyzers) | 3.6 s (p95 26.9 s) |

Leakage check: excluding the 4 vulnerable and 5 benign repositories that also appear in Model B's
training pool gives 23/62 FAIL and 58/62 not approved — the same picture.

---

## 11. Questions to expect in the demo

**Q: Are these real servers or did you write them?**
Real, published MCP servers, cloned from their own GitHub repositories at the exact release. We
did not write or modify any of their code. The automated tests still use small bundled fixtures in
`demo_servers/`, but those are not shown in the demo.

**Q: Who decided that a server should FAIL, PASS or go to REVIEW?**
Nobody on the team. The GitHub Advisory Database says *vulnerable* (with the version range) or
*patched*; official servers without advisories are expected to PASS. The scanner's verdict is
compared with that label on screen ("agrees with the label"). REVIEW is our scanner's decision, not
a published label.

**Q: How do we know the model found the actual bug and not something random?**
Each advisory links the maintainers' fix. We take the lines that fix changed and show them with a
blue bar in the code view. In all 12 vulnerable demo releases a flagged finding lies in that code,
with the advisory's threat type.

**Q: Has the model seen these servers before?**
Not in training (section 9.5). Several are in Model B's held-out test sets, and tavily-mcp's safe
functions are in the training pool.

**Q: Why is it so fast?**
The code is never executed or installed: we fetch one commit (shallow), parse it, and run the
analyzers. Model B scores ≈ 0.1–0.3 s per function on CPU, the taint analyzers take milliseconds per
file, and scores are cached per function. Small servers take 3 s; large ones up to a minute
(doris 54 s, mcp-atlassian 52 s).

**Q: Is Model B GraphCodeBERT? DeBERTa? Do you run the whole model?**
UniXcoder with a LoRA adapter (section 3). GraphCodeBERT lost the model-selection sweep; DeBERTa
was never used. The whole 12-layer model runs, with the adapter merged in.

**Q: Why not reject everything Model B flags?**
On real MCP code Model B alone would fail 41 of 46 servers (section 6.4): it sees one function and
cannot tell whether attacker input reaches it. A FAIL therefore needs a second, independent signal.

**Q: Why do some vulnerable servers only go to REVIEW?**
The taint analyzers could not prove the data flow (e.g. argument injection, cross-file flows the
analyzers do not follow), so a human decides. They are still not approved. Across all 66 real
vulnerable releases, 62 are not approved; 25 are rejected automatically.

**Q: Is there synthetic data?**
Yes, 1,280 template-generated command-injection pairs, used only for training (21% of the final
training rows). No test or validation set contains synthetic code.

**Q: How was the data labelled?**
From security-fix commits linked by advisories; every pair reviewed against a written rubric
(2,855 verdicts; about half of the automatic pairs dropped as incidental or unsure). One reviewer
did this, which is a stated limitation.

**Q: How do you know a released model is the one you evaluated?**
The model hash is pinned in the ruleset; a different model cannot PASS anything. CPU/Kaggle parity
is checked (max difference 0.0001), and inference is deterministic.

**Q: What happens if a malicious update is pushed after approval?**
The watcher detects the new commit, re-scans it through the same gate and suspends the listing on
FAIL (live demo with real mcp-maigret code, section 9.6).

---

## 12. Limitations and next steps

**Limitations (measured):**
- Path traversal and SSRF are the weakest classes; the model often still scores a *fixed* function
  high (only 4 of 55 patched releases PASS; 16 still FAIL).
- 65% of popular benign servers go to REVIEW: a heavy human load.
- Small per-class real-MCP test sets (command injection 4, code injection 5, deserialization 0).
- One reviewer labelled the pairs; 21% of the final training rows are synthetic.
- The demo set is a showcase (section 9.4); the full numbers are in section 10.

**Next steps:** retrain Model B without the overlapping repositories, with more reviewed path/SSRF
pairs and a pairwise loss (a vulnerable function must outscore its fix), accepted only if patched
FAIL drops and benign FAIL stays 0; Python inter-procedural taint; Model A (tool descriptions) and
Model C (triage) in later iterations.

### 12.1 The v8.3 retrain (Final-1): tried, not released

The next steps above were carried out as v8.3 and checked against an acceptance gate fixed before training
(`handoff/FINAL1_PLAN.md`, Phase 2). **v8.3 did not pass, so v8.2 stays the released model.**

**What changed:**
- The 9 evaluation repositories were removed from training.
- 123 real MCP functions that v8.2 wrongly flagged were added as safe examples.
- A pairwise loss on 1,157 vulnerable/fixed twins was added: a vulnerable function must outscore its fix.

Two sweeps on validation fold 0 picked `unix_r32_pair`. Language/length-matched negatives and half the synthetic
data each scored lower (`eval/results/model_b_v83_sweep.md`). Full numbers: `eval/results/model_b_v83_final.md`.

| Locked test set (same ids for both) | v8.2 | v8.3 |
|---|---|---|
| test_v6: vulnerable at FAIL / patched code at FAIL | **23** / 2 | 21 / **0** |
| test_fresh_cmdi: vulnerable at FAIL (of 12) | **11** | 10 |
| test_mcp_new: macro PR-AUC | 0.743 | **0.803** |
| test_mcp_new: vulnerable at FAIL / false alarms at FAIL | **42** / 7 | 36 / **4** |
| test_mcp_new: false alarms at REVIEW | 25 | **5** |
| Wild held-out half (12,159 functions): at FAIL | 9.5% | **3.5%** |

**Against the gate:**
- **Passes:** patched-code FAIL drops, benign FAIL stays 0, and the wild FAIL rate is lower.
- **Fails:** "vulnerable FAIL does not drop" and "test_v6 / test_fresh_cmdi recall not lower". The three
  command-injection functions that drop out of FAIL score 0.57–0.70, so they reach REVIEW, not PASS.

**Why:** v8.3 ranks code better and raises far fewer false alarms. Its per-class FAIL thresholds, tuned on
out-of-fold scores, are stricter (cmdi 0.15 → 0.70 raw) because the out-of-fold pool now includes the MCP safe
examples. We did not re-pick thresholds after seeing the test results: that would be tuning on the test sets.

**What we keep from it:** the evidence that the pairwise loss reduces patched-code FAILs and that real MCP safe
examples cut false alarms. The next retrain should combine them with a FAIL-threshold rule fixed in advance that
holds recall, for example a per-class recall floor on out-of-fold scores.

---

## 13. Reproduce and file map

```bash
npm install && npm run seed && npm start                # marketplace on :3000 (+ AST :8701, Model B :8765)
node scripts/build_real_demo.js                          # labels for the demo servers (from eval data)
node scripts/verify_real_demo.js                         # rescan all 17, compare with labels
npm test && npm run test:e2e                             # unit + browser tests
E2E_LIVE_TESTBED=1 npx playwright test tests/e2e/live_testbed.spec.js   # live: real release + rug pull
node eval/run_eval.js --set all --out runX && node eval/report.js runX  # full real-world evaluation
```

| What | Where |
|---|---|
| Dataset build, review rubric and verdicts | `mcp_secure/dataset_v8/` (Kaggle dataset `muhammadtalhaqamar/model-b-v8-data`) |
| Advisory extraction | `mcp_secure/general_cve/` |
| MCP corpus | `mcp_secure/corpus/` |
| Synthetic generator | `mcp_secure/model_b_dataset/generate_synthetic_mcp.py` |
| Training script | `mcp_secure/kaggle_v8/train_v8.py` (Kaggle notebook `muhammadtalhaqamar/model-b-v8`) |
| Released model, config, training report | `model_b_service/model_b_v8/` (`final_report.json`) |
| Inference service | `model_b_service/model_b.py`, `serve.py`, `textprep.py` |
| Model card | `model_b_service/MODEL_CARD.md` |
| Policy | `src/mcpsecure/ruleset.json`, `src/mcpsecure/policy/engine.js` |
| Demo servers and labels | `src/mcpsecure/real_demo.json`, `scripts/build_real_demo.js`, `scripts/verify_real_demo.js` |
| Ground truth in scan records | `src/mcpsecure/ground_truth.js` |
| Real-world evaluation | `eval/` (`corpus.json`, `benign.json`, `fix_lines.json`, `results/run7gpu.md`) |
| Mid 1 report (pipeline, analyzers, all results) | `MID1_REPORT.md` |
