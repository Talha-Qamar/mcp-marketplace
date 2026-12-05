# Model C scan service

Production inference for **Model C**, the MCP Secure verification model (ModernBERT-base, full
fine-tune, one sigmoid head). It is the `triage` slot on port **8704**.

Model C does not look for threats. It audits findings the other analyzers already raised. One
example = one finding; the input is the *claimed threat* plus the *evidence* for it, and the output
is the calibrated probability that the finding is a true positive.

| per finding | when |
|---|---|
| `confirm` | p ≥ `t_c` |
| `reject` | p ≤ `t_r` |
| `uncertain` | in between |

The orchestrator calls this only once the policy has already returned REVIEW
(`config/analyzers.json`: stage `triage`, `when: REVIEW`), and stores the answer in the scan record
*beside* the verdict, never inside it.

## It never changes a verdict

Spec D2 / FR-5.8. Three things enforce it, and all three are tested:

1. The service returns `findings: []` — always. A finding is the thing a policy rule can act on, so
   an advisory must not be one. (`tests/test_model_c.py::TestNeverChangesAVerdict`)
2. The pipeline runs the triage slot *after* `policy.decide()` has returned, on its result.
3. The slot is `required: false`: Model C down → the scan still completes, triage records
   `unavailable`, the verdict is unchanged.

## It never sees the analyzer's confidence

The independence claim in `training/model_c/RESULTS_model_c_v1.md` rests on Model C not being able
to echo the analyzer it audits. `textprep.build_input()` is where that is enforced: the input text
carries the threat, the tool signature and the evidence, and **no score, severity, analyzer id,
summary or finding id**. Two findings that differ only in score build a byte-identical input, and
`tests/test_textprep.py::TestNoAnalyzerSignalLeaks` holds that line.

`severity` is read once, later, by the server-level decision rule only — off the policy's finding,
never out of the model.

## The server-level recommendation

```
reject     any finding that drove REVIEW is confirmed at severity >= medium
approve    every finding that drove REVIEW is rejected, AND the REVIEW came only from findings
           -- UNREACHABLE IN v1, see below
uncertain  anything else
```

**v1 runs in confirm-only mode and never returns `approve`.** `decide_scoped` maps `reject` to
`uncertain`, so no `per_finding` list can be all-rejected and the middle branch has no inputs that
satisfy it. The reason is that v1 confirmed only 37.5% of unseen injections in evaluation and
*rejected* the misses, which combined with the rule above could have advised approving a genuinely
poisoned server. `MODEL_CARD.md` "Confirm-only" and `RESULTS_model_c_v1.md` §9.1 carry the full
reasoning; the rule is printed whole here because it is FINAL1_PLAN §3's rule and v2 re-enables
rejects by changing `decide_scoped`, not by rewriting it.

"Findings that drove REVIEW" are the `finding_ids` of `context.reasons` whose `verdict` is `REVIEW`.
A REVIEW reason that carries **no** finding ids — insufficient coverage, an unavailable analyzer, a
runtime-built description — can never be cleared by a finding-level model, so it rules out
`approve`. It does not rule out `reject`: a confirmed serious finding still stands on its own.

The rationale is a deterministic template, one line per finding (id, threat, decision, probability).
`contracts/analyzer-result.schema.json → recommendation.per_finding[]` carries the machine-readable
version.

## Setup

```bash
cd model_c_service
python -m venv .venv && . .venv/Scripts/activate     # Windows; use .venv/bin/activate elsewhere
pip install -r requirements.txt
```

## Weights

Not in git (`.gitignore`: `model_c_service/model_c_v*/`). Put the model folder at
`model_c_service/model_c_v1/`, or anywhere else and point `MODEL_C_DIR` at it. It must contain
`model.safetensors`, `config.json`, `model_c_config.json` and the tokenizer files.

```bash
# v1 was NOT trained on Kaggle: the run is on an RTX 3080 (see MODEL_CARD.md, Training run).
# Ask Mustafa for the model_c_v1/ folder -- 598 MB, so it travels out of band, not through git.
python release.py <run-dir> ../training/model_c/data --name model_c_v1
sha256sum model_c_service/model_c_v1/model.safetensors
# e702712549b730f580af0b48ab3669ebea2b68ecf5baede47d47edc2c8a7be0b   598,436,708 bytes
```

`release.py` is the supported path rather than copying by hand: it validates the config, rebuilds
`parity/model-c-v1.jsonl`, runs the parity check and the self-test, and refuses to install anything
that fails either. Released 2026-12-05: parity max |CPU - training run| 5.56e-07 against a 1e-3
tolerance, self-test 5 of 5, `artifact_hash sha256:1a5297a90d52f151...`.

`model_c_config.json` must carry exactly these keys (validated on load, and by `release.py` before
anything is installed):

```json
{"version": "model-c-v1", "backbone": "answerdotai/ModernBERT-base",
 "max_len": 1024, "stride": 768, "max_windows": 4,
 "temperature": 1.0, "t_c": 0.90, "t_r": 0.10,
 "threats": ["command_injection", "..."]}
```

Check that this machine scores like Kaggle did (must print `PASS`):

```bash
python parity_check.py          # uses parity/<version>.jsonl, no dataset needed
```

It fails on any probability more than 1e-3 from the Kaggle score, and also on any score that stays
inside tolerance but crosses `t_c` or `t_r` — a drift that flips a decision is a release blocker
even when it is small.

## Running before the weights exist

The service boots with a stand-in scorer so the contract, the tests and the conformance suite can
run while training is still queued:

```bash
MODEL_C_STUB=1 python serve.py --port 8704
```

It is opt-in, reports `engine: heuristic` and version `model-c-v0-stub` rather than impersonating a
trained model, and stamps a warning into every result's `coverage.notes` and into the rationale.
**Numbers from a stub run never go in a report.** Without `MODEL_C_STUB`, a missing `model_c_v1/`
is a hard exit at start-up, not a silent fallback.

## Run

```bash
python serve.py --port 8704                      # HTTP service (analyzer contract)
python model_c.py hash                           # artifact hash
python model_c.py selftest
python model_c.py score "[THREAT] command_injection [KIND] code [TOOL] run(params: cmd) [EVIDENCE] ..."
python -m unittest discover -s tests             # service tests (no weights needed)
node ../scripts/conformance.js --url http://127.0.0.1:8704
```

Wire it into a scan with `MODEL_C_URL=http://127.0.0.1:8704` (the default in
`config/analyzers.json` is empty, which leaves the slot unavailable).

## Environment

| variable | default | meaning |
|---|---|---|
| `MODEL_C_DIR` | `model_c_service/model_c_v1` | where the weights are |
| `MODEL_C_STUB` | unset | `1` serves a stand-in scorer instead of the model |
| `MODEL_C_THREADS` | 4 | torch CPU threads (determinism: fixed, not auto) |
| `MODEL_C_BATCH` | 8 | windows per forward pass |
| `MODEL_C_MAX_WINDOWS` | config `max_windows` | windows scored per example |
| `MODEL_C_MAX_FINDINGS` | 200 | findings scored per scan, to bound latency |

## Files

| file | what |
|---|---|
| `textprep.py` | `(finding, bundle) → input text`; shared with the dataset builder |
| `model_c.py` | the scorer, the stub, and the decision rule as pure functions |
| `serve.py` | the analyzer-contract HTTP service |
| `parity_check.py` | local CPU == Kaggle within 1e-3, and no decision flips |
| `release.py` | install weights, write the parity fixture, print the hash |
| `MODEL_CARD.md` | what it was trained on, what it is measured at, where it fails |
| `tests/` | 110 tests; none need weights |

Training code, data and results: `../training/model_c/`.
