# Model C hand-off (branch `final1/model-c`)

For Muhammad, per `handoff/FINAL1_TEAM_PLAN.md` §3.1 step 4. Detail lives in
`model_c_service/MODEL_CARD.md` and `model_c_service/README.md`; this note is what you need to wire
it up and what you must not assume.

## The artifact

| | |
|---|---|
| Version | `model-c-v1`, `answerdotai/ModernBERT-base` fine-tune, CPU, deterministic |
| `artifact_hash` | `sha256:01023f6c9e686556941897ad1035d538a787913b263dfa2c4d472c27e9ef2c6c` |
| `model.safetensors` | `sha256:e702712549b730f580af0b48ab3669ebea2b68ecf5baede47d47edc2c8a7be0b`, 598,436,708 bytes |
| Released | 2026-12-05 — parity 5.56e-07 against a 1e-3 tolerance, self-test 4 of 4 |
| Scope | **`tool_poisoning` only** (see below — this one matters for the UI) |

**Getting the weights.** 598 MB, so not in git and not through a PR: ask me for the
`model_c_v1/` folder and install it with

```bash
cd model_c_service
python release.py <folder> ../training/model_c/data --name model_c_v1
```

Do that rather than copying by hand. `release.py` validates the config, rebuilds
`parity/model-c-v1.jsonl`, runs the parity check and the self-test, and refuses to install anything
that fails either — which is the only thing standing between a corrupted download and a model that
serves confident nonsense. It prints the two hashes above; if they differ, stop and tell me.

## Already done on your side — nothing needed

The merge from `final1/models-abc` brought these in and they work as-is:

- `config/analyzers.json` → the `model_c` entry (`stage: triage`, `when: REVIEW`, `required: false`,
  `timeout_ms: 300000`).
- `src/mcpsecure/orchestrator/local_services.js` → the `model_c` recipe, including the
  `MCS_MODEL_C_STUB=1` fallback and the three "missing" messages.
- `package.json` → `analyzer:model-c` and `analyzer:model-c-stub`.
- `public/js/mcpsecure.js` → the Model C card reads `scanRecord.triage` and already shows the
  decision, rationale, per-finding decisions, the artifact hash and a `STUB` badge.
- `test/model_c.test.js` → verdict identical with Model C on and off, and unchanged when it is down.
  Both pass against the merged code.

## What is actually left for you

1. **`analyzerPins.model_c` in `src/mcpsecure/ruleset.json`** — `sha256:01023f6c…e9ef2c6c`.
   `release.py --pin` would write it, but it is off by default on purpose: Model C is advisory, so
   its pin is a record rather than a safety check, and the ruleset is yours. Bump `policyVersion`
   with it if that is your convention.
2. **The UI should distinguish two different `uncertain`s.** See the scope section below. The
   information is already in the result, at `coverage.notes`, naming the threat.
3. ~~Conformance against the real model~~ — **done, 2026-12-05.** `node scripts/conformance.js`
   against the trained model passes every check, including all 11 triage checks: `per_finding`
   cites only findings it was given, no findings of its own (FR-5.8), deterministic across two
   runs, a REVIEW reason with no finding ids rules out `approve`, and an empty context is a
   contract status rather than an error. Run on port 8714 rather than 8704, for the reason in the
   next item; worth one re-run on 8704 once that is cleared.
4. **The venv path in `local_services.js` is POSIX-only** — `.venv/bin/python`. On Windows it is
   `.venv/Scripts/python.exe`, so `npm start` reports "model_c_service/.venv not found" and falls
   back. Model A and B have the same line, so this is a pre-existing pattern rather than something
   Model C introduced, but it decides whether the live demo can run Model C on my machine. Your
   file, your call.

## The scope, and why it changes what the UI should say

v1 was trained on seven threats and is released for one. Any threat other than `tool_poisoning`
comes back `uncertain` whatever the model scored, enforced in `model_c.decide_scoped` and covered by
`artifact_hash`.

This is not caution, it is a measured limit. The honest test of a verification model is whether it
can tell a vulnerable function from the commit that fixed it. On tool descriptions it ranks the bug
above its own fix in 999 of 1,000 pairs. On code it manages 0.668 out of fold and 0.523 on the
locked test — a coin flip — with 88.6% of code pairs scoring within 0.05 of each other. Full
argument: `training/model_c/RESULTS_model_c_v1.md` §4.1.

**So a code finding showing `uncertain` is not the model hedging — it is the model declining.** A
reviewer who reads "3 findings uncertain" will hear a hesitant model and discount it; the truth is
that this model was never validated on those threats. The result already carries the distinction in
`coverage.notes`:

```
3 finding(s) are outside this model's validated scope (tool_poisoning) and are reported
uncertain whatever they scored: command_injection, ssrf. See
training/model_c/RESULTS_model_c_v1.md section 8.
```

Surfacing that in the card — even as "outside validated scope" next to those rows — is the
difference between an advisory a reviewer can use and one they learn to ignore. `/v1/health` also
reports `threats: ["tool_poisoning"]`, the full trained list under `trained_threats`, and a
`scope_note`.

## Things you can rely on, and one you cannot

**Rely on:**
- **It never changes a verdict.** `findings` is always `[]`, it runs only after the policy has said
  REVIEW, and its answer is stored beside the verdict. `test/model_c.test.js` asserts the verdict is
  identical with Model C on and off over every demo and adversarial case (FR-5.8, spec D2).
- **Determinism.** Same bundle and context twice gives byte-identical output. Fixed threads, fixed
  seed, `torch.use_deterministic_algorithms`.
- **A REVIEW reason with no finding ids can never be cleared.** Coverage gaps, an unavailable
  analyzer and runtime-built descriptions all force at most `uncertain`, because a finding-level
  model has nothing to score for them.
- **The probability is reported even when scope overrides the decision**, so the advisory stays
  auditable.

**Do not rely on:** the aggregate 0.9280 confirm precision as evidence Model C triages code. It is
a weighted average over a locked test that is 54% `tool_poisoning`. Quoting it as a general figure
is the one thing in this hand-off that would be actively misleading.

## I changed two files of yours, with the plan's permission

`FINAL1_PLAN.md` §3d says "if per-finding decisions need their own field, extend the schema and
conformance suite together", so:

- `contracts/analyzer-result.schema.json` — added `recommendation.per_finding[]`
  (`finding_id`, `slot`, `threat`, `decision`, `p`).
- `scripts/conformance.js` — added the triage checks: a triage analyzer cites only findings it was
  given, emits none of its own, stays deterministic, and never returns `approve` when a REVIEW
  reason carried no finding ids.

Both predate this merge. Flagging them because they are your files and they will appear in the PR
diff rather than because anything is in doubt.

## Gotchas

- **Check nothing stale is on 8704 before you demo.** On my machine two processes from earlier
  sessions were still bound to it and answered before the real service did, reporting
  `version: model-c-v0-stub`, `engine: heuristic` and nine threats including
  `preference_manipulation`. Anything hitting `127.0.0.1:8704` got heuristic answers presented as
  Model C, with **no `STUB` badge**, because the badge only appears when the launcher started
  `scripts/model_c_stub.py`. A demo would have shown a Model C card full of invented triage and
  looked entirely normal. `netstat -ano | findstr :8704` before trusting a scan, and compare the
  `artifact_hash` in the card against the one at the top of this note -- that comparison is the
  cheap check, and it is the reason the card shows the hash at all.

- **Windows:** `test/model_c.test.js` needs `MCS_PYTHON=python`. It starts the stub with `python3`,
  which on Windows resolves to the Microsoft Store alias, prints an install prompt and exits, so the
  test fails after a 15 s timeout with `Model C stub (confirm) did not start` — which reads like
  Model C is broken. It is not. Recorded in `eval/TEST_CASES.md` §4.
- **`transformers` is pinned to 5.20.2** in `model_c_service/requirements.txt`, deliberately
  different from Model A's 4.57.1. Separate venvs; do not merge them.
- **First call is slow.** Model load is a few seconds, then roughly 100–300 ms per finding on a
  laptop CPU. The analyzer entry allows 300 s because a REVIEW can carry many findings;
  `MODEL_C_MAX_FINDINGS` (default 200) bounds it.
- **`MCS_MODEL_C_STUB=1` is not the model.** `scripts/model_c_stub.py` returns fixed answers. The
  UI's `STUB` badge is the only thing distinguishing it on screen, so keep it.
- **Moving `t_c` or `t_r` invalidates the report.** They are inside the hashed artifact, every
  confirm/reject/uncertain figure is defined at them, and `parity_check.py` fails on any score that
  crosses one. If a threshold needs to move, it is refitted out of fold and re-reported — never
  tuned against the locked test.

## Still open on my side

- `eval/TEST_CASES.md` §4 needs a row for the Phase 3c work (the bias checks and the threshold
  crossing). The §4 rows that are there are current and passing: 478 tests.
- `fyp/ownership/mustafa.md` — mine to write.
- Carry-forward, not blocking: novel injections land in 0.3–0.6 and are rejected rather than
  escalated, because the uncertain band is only 0.5255–0.6109 wide. Widening it is a real
  improvement and must be fitted out of fold. `RESULTS` §8 has the list.
