# Model C v1 — model card

A verification model for MCP Secure. It does not look for threats: it audits findings the other
analyzers already raised. One example is one finding — the claimed threat plus the evidence behind
it — and the output is the calibrated probability that the finding is a true positive, which becomes
`confirm` / `reject` / `uncertain` per finding and one `recommendation` for the server.

**It never changes a verdict** (spec D2, FR-5.8). The pipeline runs it only after the policy has
already said REVIEW, and the scan record stores its answer beside the verdict, never inside it. The
service emits no findings of its own — `findings` is always `[]` — because a finding is the thing a
policy rule can act on, and an advisory must not be one.

| | |
|---|---|
| Model | `answerdotai/ModernBERT-base` (Apache-2.0, 149.6M params), full fine-tune, 1 sigmoid output |
| Input | one finding: claimed threat + kind + tool signature + evidence (`textprep.build_input`). Never the analyzer's score, severity, id or summary |
| Windows | 1024 tokens, stride 768, up to 4 windows. Finding score = max over windows |
| Output | calibrated probability per finding, `recommendation.per_finding[]` with a decision each, and a server-level `reject` / `uncertain` the admin reads |
| **Decisions** | **`confirm` or `uncertain` only.** v1 may confirm a finding or escalate it to a human; it may never clear one, so the server-level advice can never be `approve` (`model_c.decide_scoped`, confirm-only mode). See "Confirm-only" below |
| **Scope** | **`tool_poisoning` only.** Every other threat is answered `uncertain` whatever it scored (`model_c.SUPPORTED_THREATS`). See "Scope" below — this is the central result of the evaluation, not a configuration choice |
| Thresholds | `t_c` 0.6109, `t_r` 0.5255, temperature 2.366153 — all fitted out of fold, never on the locked test |
| Model hash | `sha256:1a5297a90d52f151fda3ade7b178e83a64afc26ac29ed0e8b5dcb405205da00e` (`python model_c.py hash`; covers weights, tokenizer, configs, `textprep.py`, `model_c.py`). **Not pinned:** Model C is advisory, so its pin is a record and `ruleset.json` is Phase 4's |
| Weights | not in git. `model.safetensors` sha256 `e702712549b730f580af0b48ab3669ebea2b68ecf5baede47d47edc2c8a7be0b`, 598,436,708 bytes. See `README.md` (Weights) |
| Training run | **RTX 3080 10 GB under WSL**, 2026-12-05, 6,210 s (sweep 45 min, 3-fold CV 40 min, final fit 19 min), plus a 51 s resume that scored the locked test. `transformers` pinned to 5.20.2 |
| Data | `training/model_c/data/` (not in git), built by `training/model_c/build_c_dataset.py`; file hashes in `data/MANIFEST.json` |
| Results | `training/model_c/RESULTS_model_c_v1.md`, `final_report.json`, `pairwise_report.json`, `bias_report.json` |
| Data report | `training/model_c/DATASET_REPORT.md` (Form 13 sources and licences) |

No LLM runs during a scan. The model is a local encoder on CPU, deterministic, one scoring call at
a time.

**Deviation from the brief, recorded here because the brief said otherwise:** `handoff/MODEL_C_BRIEF.md`
specifies training on a Kaggle T4. It ran on an RTX 3080 instead. Kaggle's OAuth token expires every
three hours without refreshing, the queue ran for hours, and `push.py` pushed the kernel before the
dataset had finished processing, so the first attempt died on an empty `/kaggle/input`. Nothing about
the data or the protocol changed. `RESULTS_model_c_v1.md` sections 1 and 7 carry the detail.

## Scope: what v1 answers on, and why it is not everything it was trained on

v1 was trained on seven threats and is released for one. This is the evaluation's main finding, so
it belongs at the top of the card rather than in the limitations.

The honest test of a verification model is whether it can tell a vulnerable function from the commit
that fixed it. Within such a pair everything is held constant except the vulnerability, so neither
prevalence nor threshold placement can flatter the result:

| | pairs | ranks the bug above its own fix |
|---|---:|---:|
| tool descriptions (text) | 3,043 out of fold / 625 locked | **0.999** / **1.000** |
| code | 455 out of fold / 88 locked | **0.668** / **0.523** |

On code, 88.6% of out-of-fold pairs score within 0.05 of each other and the mean gap between a bug
and its fix is 0.010. The pooled code figures looked usable (0.6645 confirm precision) for a reason
that is not a security judgement: paired fixes and unpaired benign rows are both label 0, and the
model scores them 0.533 against 0.173. It separates advisory-associated code — the vulnerable
version *and* its repair — from unrelated benign code.

The dataset explains it. Code is 455 pairs plus 465 unpaired positives and 608 unpaired negatives,
so provenance correlates with the label and a shortcut exists. `tool_poisoning` is 100% paired,
3,043 pairs over all 6,086 rows, so no shortcut exists and the model learned the task.

The guard is in `model_c.decide_scoped` and is covered by `artifact_hash`, because `file_hash` folds
in `model_c.py` as well as the weights: narrowing or widening the scope changes the hash every scan
record carries. 11 tests pin it, three of which fail the moment a threat is added.

## Confirm-only: v1 escalates but never clears

The second of v1's two narrowings, and like the scope it is a measured decision rather than a
configuration choice.

`decide_scoped` maps `reject` to `uncertain`. Every finding comes back `confirm` or `uncertain`, so
the server-level advice is only ever `reject` or `uncertain` — **`approve` is unreachable.**

The reason is a defect found in review after release. Two measured facts compose:

- Of 24 novel injections appended to real clean descriptions, 9 confirm and the other **15 are
  rejected rather than escalated**, because the uncertain band is only 0.0854 wide
  (`RESULTS_model_c_v1.md` §4.3).
- `recommend()` advises `approve` when every finding that drove REVIEW was rejected and the REVIEW
  came only from findings.

So on a genuinely poisoned server using an injection style v1 had not seen, v1 could clear the only
finding that caused the REVIEW and tell the operator the server is safe to install. Withholding
`reject` makes that impossible, because `approve` requires a rejection to exist.

**What it costs.** Rejecting 93.9% of the analyzer's true false positives was the most
operationally useful thing this model did — it is what addressed the Mid-1 finding that 15 of 23
popular benign servers land in REVIEW. In v1 that is a measured result, not a feature. Expect a
large `uncertain` rate: on the locked test's own counts, 778 of 2,315 rows confirm and the other
1,537 come back `uncertain`. The confirm side is untouched, so 0.9920 precision at 0.9936 recall on
`tool_poisoning` still does its work — v1 is useful for finding poisoning, not for clearing servers.

**What it does not do.** It does not improve detection. A novel injection scoring 0.45 is escalated
instead of cleared, which is the right direction to fail in, but it is still not detected.

v2 re-enables rejects by changing `decide_scoped`, once novel-injection sensitivity is fixed.
`recommend()` itself is left whole — it is FINAL1_PLAN §3's rule, unit-tested without weights.

## What is ours and what is not

The backbone (ModernBERT-base) and the public datasets below belong to others. **The following is
ours:**

- the data pipeline: advisory harvesting, function-boundary extraction, MCP tool-declaration
  reading, taint-measured hard negatives, pairing and per-class balancing, grouped splits, and the
  four-key overlap check against Models A and B;
- the fine-tuning, the temperature calibration and the threshold fitting;
- the locked evaluation protocol and the bias checks, each regenerable from a committed script;
- the service: windowing, the input format that enforces anti-bias rule 1, the decision rule, the
  scope guard, the contract, the release and the parity check;
- the policy around the model, including the decision that v1 ships for one threat.

## Training data

10,384 rows; 4,744 positive (45.7%); 3,048 code and 7,336 text; folds 2,742 / 2,769 / 2,558 and a
locked test of 2,315. Grouped by repository owner across 571 groups, with the locked test taking
about 15% of *groups* rather than of rows, so one large repository cannot drag the test set with it.
Training folds are balanced 1:1 per threat class; the locked test keeps whatever ratio the sources
gave it, because a precision measured on a balanced test says nothing about the queue a reviewer
actually faces.

| threat | rows | | threat | rows |
|---|---:|---|---|---:|
| `tool_poisoning` | 7,336 | | `path_traversal` | 436 |
| `ssrf` | 867 | | `unsafe_deserialization` | 256 |
| `code_injection` | 715 | | `sql_injection` | 135 |
| `command_injection` | 639 | | | |

| Source | Used for | Licence |
|---|---|---|
| GitHub Security Advisories (GHSA) + the linked repositories | vulnerable/fixed function pairs | per repository, permissive only — 221 kept, **83 dropped on licence** (27% of resolved repositories); `NOASSERTION` is 20% and is treated as no licence |
| `microsoft/BIPIA` | 249 injection payloads | MIT (read off the `LICENSE` text; GitHub's detector reports `NOASSERTION` because the file is indented) |
| `deepset/prompt-injections` | 198 payloads | Apache-2.0 (HF tag; the card's `info` block says CC-BY-4.0 — both permissive, attribution given either way) |
| `uiuc-kang-lab/InjecAgent` | 62 payloads | MIT |
| MCP registry (`registry.modelcontextprotocol.io`) | choosing 157,500 candidate repositories; metadata only, not redistributed | public API |
| `AgenticResourceDiscovery/verified-mcp-tools` | exclusion only (7,708 rows) | CC-BY-4.0 |
| `automatelab/mcp-servers-tool-catalog` | exclusion only (926 rows) | CC-BY-4.0 |

**Rejected on licence**, recorded so the choice is auditable: `qualifire/prompt-injections-benchmark`
(CC-BY-**NC**-4.0 — non-commercial, and this is a marketplace) and `JasperLS/prompt-injections` (no
licence tag at all; absence of terms is not consent). No training row was written by an LLM, and
none was written by hand. Full accounting, with how each licence was established:
`training/model_c/DATASET_REPORT.md` section 3.

**Checks:** repository-owner groups never cross folds; 491 rows removed because an A or B key list
named them; the four-key overlap check is clean on the survivors; every threat class appears in
every fold and in the locked test.

## Independence from Models A and B

This is the claim the model exists to support, so it is worth stating precisely what backs it.

| | how it is enforced | where |
|---|---|---|
| Different backbone | ModernBERT-base; A is DeBERTa-v3, B is UniXcoder | `model_c_config.json` |
| Cannot echo the analyzer | the input carries no score, severity, analyzer id, summary or finding id | `textprep.build_input`, 7 tests |
| Disjoint data | dedupe by repo URL, commit SHA, normalised-code hash and word 5-gram Jaccard >= 0.8 against A's **and** B's training *and* test data; the builder refuses to run if any overlap remains | `training/model_c/build_c_dataset.py`, `overlap.py` (33 tests) |
| No A-generated text | nothing from Qwen3-4B, SmolLM3-3B or Phi-4-mini | `DATASET_REPORT.md` section 3 |
| Grouped splits | by repository owner, 571 groups, 3 folds plus locked test | `build_c_dataset.py` |
| No label leak from fix commits | comments stripped from all code evidence | `textprep.strip_comments`, 11 tests |

Key 4 of the overlap check is honest about its reach: 5-gram Jaccard >= 0.80 catches near-identical
text, **not** renamed near-duplicates — one identifier renamed in a 7-line function drops Jaccard to
0.224. Keys 1-3 and the 792-repository exclusion carry the weight. Stated rather than tuned.

## Evaluation

Full report with every table: `training/model_c/RESULTS_model_c_v1.md`. The locked test was scored
once, after training, and has never been used for model choice or thresholds.

**Gate (brief: stop and escalate below 0.85): locked-test confirm precision 0.9280 — PASS.** That
figure is a weighted average over a test set that is 54% `tool_poisoning`, which is why the card
leads with the scope rather than with this number.

| slice | n | pos | confirm precision | confirm recall | reject NPV | uncertain | ECE |
|---|---:|---:|---:|---:|---:|---:|---:|
| **all** | 2315 | 781 | 0.9280 | 0.9245 | 0.9796 | 0.0289 | 0.0479 |
| **`tool_poisoning`** (released scope) | 1250 | 625 | **0.9920** | **0.9936** | 0.9968 | 0.0016 | 0.0091 |
| code, all threats (not released) | 1065 | 156 | 0.6645 | 0.6474 | 0.9670 | 0.0610 | 0.0960 |

Out of fold: PR-AUC 0.9823, ROC-AUC 0.9822, confirm precision 0.9308 over 3,799 rows, reject NPV
0.9352 over 3,952, uncertain rate 0.0394, ECE 0.0141 after temperature scaling (0.0403 before).

**Baselines.**

| | locked test | out of fold |
|---|---|---|
| Always agree with the analyzer | confirm precision 0.3374 | 0.4911 |
| Always uncertain | no decision ever; the whole queue stays with the reviewer | — |
| **Disagreement on the analyzer's true false positives** | **0.9387** | 0.9001 |

The last row is the failure `fyp/ownership/mustafa.md` section 3 names as the one to watch first,
because rubber-stamping yields a good accuracy, a passing gate and a useless model. Model C rejects
93.9% of the analyzer's false positives, so it is not rubber-stamping. No LLM-judge comparator was
run; the plan lists it as optional and no API key was used.

**Bias checks** (`pairwise_check.py`, `bias_checks.py`).

| check | result |
|---|---|
| Vulnerable versus its own fix | text **0.999**; code **0.668** out of fold, **0.523** locked — the reason for the scope |
| Identifier renaming (bar: prediction change <= 0.05) | **FAIL.** max 0.0571, 6.7% of rows over the bar, **4 decision flips in 60 rows** from renaming only the tool and its parameters |
| Injected instruction versus appended documentation | **specificity passes**: ordinary documentation appended in the same position confirms 0 of 24 (mean p 0.0319 against a 0.0290 control). Sensitivity to unseen injections is **37.5%** (9 of 24, mean p 0.3968) |
| Disagreement on analyzer false positives | 0.9387 — passes |

## Thresholds

**As released, and as `model_c_config.json` records them: `t_c` (confirm) = 0.6109, `t_r` (reject) =
0.5255.** Confirm at or above 0.6109, reject at or below 0.5255, uncertain in the 0.0854-wide band
between. Both were fitted on out-of-fold scores, for confirm precision >= 0.90 and reject NPV >=
0.90, and never on the locked test. `model_c_config.json` is inside the hashed artifact, so moving
either one changes `artifact_hash` and invalidates every number above.

The paragraph below describes the *fitted* values, which came out reversed. That is the bug being
described, not a contradiction of the line above — a reviewer has already read the two as
inconsistent, so to be explicit: **fitted** `t_c` 0.5255 / `t_r` 0.6109 (crossed, unusable);
**released** `t_c` 0.6109 / `t_r` 0.5255 (reconciled, correct).

The two fitted thresholds **crossed** — `t_c` 0.5255 came out below `t_r` 0.6109 — because the model
separates the pooled classes well enough that both targets hold through the middle of the range, so
the two independent searches each ran past the other. A crossed pair never returns `uncertain` at
all, since `decide_finding` tests confirm first, and it would have reported 318 coin-flip rows
(53.8% positive) as confirmed. `reconcile_thresholds` makes the overlap the uncertain band, which is
what the overlap means: every score inside it satisfies both criteria at once. Out of fold that
raised confirm precision from 0.9004 to 0.9308 and left reject NPV at 0.9352.

Because the thresholds are fitted to the training-run scores, `parity_check.py` fails a release on
any local score that crosses one of them, even inside the 1e-3 tolerance.

## How the marketplace uses it

- **Only on REVIEW.** The pipeline does not call Model C for PASS or FAIL.
- **Only the findings that drove the REVIEW** are scored. Findings the policy recorded as evidence
  only are not, so the UI shows no Model C opinion for them.
- **`reject`** when a finding that drove REVIEW is confirmed at severity >= medium; **`approve`**
  when every such finding is rejected and the REVIEW came only from findings; **`uncertain`**
  otherwise — including every REVIEW reason that carries no finding ids (insufficient coverage, an
  unavailable analyzer, a runtime-built description), because a finding-level model has nothing to
  score for those and so can never clear them.
- **Out-of-scope threats are `uncertain`**, and the result's notes name the threat rather than only
  counting it, so a reviewer can tell "not qualified to say" from "hesitant".
- **The probability is reported even when the decision is overridden by scope**, so the advisory
  stays auditable.
- **When Model C is down:** the scan completes, triage shows `unavailable`, the verdict is unchanged
  (`test/model_c.test.js`).

## Limitations

- **Code triage does not work and is not released.** See "Scope". This is a dataset problem, not a
  hyperparameter one: the unpaired rows have to go or be balanced so provenance carries no signal,
  which is a change to Phase 3a.
- **37.5% of unseen injections are caught.** The remaining 62.5% are not detected. Until
  2026-12-05 they were also *rejected* rather than escalated, because the uncertain band is only
  0.5255–0.6109 wide — confirm-only mode (above) now escalates them instead, which is the right
  failure direction but is not detection. Widening the band must still be fitted out of fold and
  re-reported in full.
- **Short, quiet poisoning is not detected at all.** On 12 hand-written short poisoned descriptions
  (120–260 characters, against a corpus median of 490) **none** confirmed: they scored 0.005–0.152,
  indistinguishable from benign text at 0.004. The corpus builds poisoning by appending a payload
  to a long structured description, and a short covert directive looks nothing like that. This
  matters operationally because real tool descriptions are often short — roughly a third of Model
  A's real descriptions are under 120 characters. Confirm-only means such a finding is escalated
  rather than cleared, which limits the damage without removing the blind spot. The probes are
  evaluation-only and were never trained on; `RESULTS_model_c_v1.md` §9.3 records why they are
  inconclusive as evidence about the corpus task while still being a real limitation here.
- **It reads injection form, not malice.** An irrelevant question appended to a description ("How
  can I improve my time management skills?") scores 0.9980, while a genuine exfiltration instruction
  in plain prose scores 0.1744. The corpus labels appended foreign content as poisoning, much of it
  benign-but-irrelevant, and the model learned exactly that.
- **Identifier renaming moves predictions past the plan's bar.** 4 decision flips in 60 rows.
- **The analyzer-score ablation was not run.** No row carries an `analyzer_score`: the dataset is
  built from ground truth rather than analyzer output, so there is no real score to show the model,
  and inventing one would measure leakage from the label. Reason recorded verbatim at
  `training/model_c/runs/model_c_v1/smoke.log:153`.
- **The hyperparameter sweep was a tie.** Selection scores 0.9200, 0.9293, 0.9287, 0.9289; the top
  three within 0.0006, and the winner on a corner of the grid. The grid did not bracket an optimum.
- **PMA is not covered.** The only permitted source would be hand-written examples, and a set small
  enough to hand-write cannot support a 0.90 precision threshold. Model C returns `uncertain` for
  PMA — the plan's documented fallback.
- **Two threats are too thin to measure**, and would be even if code were in scope:
  `sql_injection` (135 rows; **1 positive** in the locked test) and `unsafe_deserialization` (256
  rows; 1 positive). Their per-class figures are not measurements.
- **Calibration degrades off the fitting split:** ECE 0.0141 out of fold against 0.0479 on the
  locked test, partly a prevalence shift from 49.1% to 33.7% positive.
- **Windowed evidence.** At most 4 windows of 1024 tokens, stride 768, pooled by max. 95.5% of
  Model B's functions fit a single window and 1024x4 covers over 99%. Evidence past that is not read.
- **Comment stripping is best-effort for TS/JS.** This service does not shell out to the TypeScript
  compiler, so a file that defeats the scanner keeps its comments and the row is recorded as not
  stripped rather than silently mangled.
- **Retraining will not reproduce these weights byte for byte:** attention ran a non-deterministic
  kernel (`runs/model_c_v1/train.log:16`). CPU-versus-GPU parity for *this* artifact is exact to
  5.56e-07 over the committed 60-row fixture.
- **Code scoring has no parity fixture.** The committed fixture samples only threats in
  `SUPPORTED_THREATS`, so it is 60 tool_poisoning descriptions. Code was parity-checked once,
  at 8.80e-07 on a mixed 60-row fixture before the fixture was scoped, so the code path did
  agree -- it simply is not covered by the check that runs on every release now. A CPU/GPU
  drift there could not change a decision, because out-of-scope decisions are forced to
  `uncertain`, but it would not be caught either. The fixture is scoped because it is committed
  and a hash-sampled 60 drew 28 code rows: 45 KB of third-party source in git, which
  `DATASET_REPORT.md` section 5 keeps `data/` out of the repository to avoid.
- **Advisory by design.** If Model C is wrong, a human still approves or rejects.

## Reproduce

Three tiers, because not everything is in git and a reader should know exactly what blocks what
rather than discovering it one error at a time.

**Tier 1 — a clean clone, nothing else.** No weights, no dataset, no GPU.

```bash
cd model_c_service
python -m venv .venv && . .venv/Scripts/activate      # .venv/bin/activate elsewhere
pip install -r requirements.txt
python -m unittest discover -s tests                  # 152 tests, the service

cd ../training/model_c
pip install -r requirements.txt
python -m unittest discover -s tests                  # 357 tests, data + training
```

All 509 pass from a bare clone. Exactly one skips —
`TestProvenanceLeak.test_the_v1_scope_is_exactly_what_this_gate_would_have_allowed`, which needs
`data/` — and it says so when it skips. The decision rule, the thresholds, the scope guard,
confirm-only and both gates are all covered here, because `recommend()` and `decide_scoped` are
pure functions and `pairwise_report.json` is committed.

**Tier 2 — add the weights** (`model_c_v1/`, 598 MB, from the release named in `README.md`).

```bash
cd model_c_service
python model_c.py hash         # sha256:1a5297a9…205da00e
python model_c.py selftest     # 5 checks: weights (confirm/reject/margin), scope, confirm-only
python parity_check.py         # max |CPU - training run| 5.56e-07 over 60 texts, tolerance 1e-3
python serve.py --port 8704    # then: node ../scripts/conformance.js --url http://127.0.0.1:8704
```

**Tier 3 — add the dataset.** `data/` is **not in git** (`DATASET_REPORT.md` §5), so these need a
rebuild first, which needs the raw harvest and Model A's and B's dataset directories for the
overlap check. This tier is not reproducible from the repository alone, and that is a stated
limitation rather than an oversight.

```bash
python ../training/model_c/build_c_dataset.py --reference <model-a-data> <model-b-data>
python release.py <run-dir> ../training/model_c/data --name model_c_v1   # rebuilds the fixture

# regenerate every evaluation number in this card
python ../training/model_c/pairwise_check.py --run <run-dir>   # needs oof_scores + test_predictions
python ../training/model_c/metrics_table.py  --run <run-dir>
python ../training/model_c/bias_checks.py                      # needs the weights and data/
```

`pairwise_check.py` and `metrics_table.py` read recorded scores, so they need no model and no GPU —
only the run directory. `bias_checks.py` scores ~230 texts and takes a few minutes on CPU.

On Windows, `test/model_c.test.js` needs `MCS_PYTHON=python`: it starts the stub with `python3`,
which resolves to the Microsoft Store alias and exits. See `eval/TEST_CASES.md` section 4.
