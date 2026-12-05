# Ownership note: Muhammad (integration and end-to-end tests)

> **GenAI disclosure:** this note was drafted by Claude (Anthropic, Claude Opus 5.5) at my request,
> from the code and the descriptions of PRs #3 and #4. I reviewed it against the code before it was
> pushed and I answer for every statement in it. It is listed on Form 13 as Core-assist.

## What I own
Integration of Models A, B and C into the marketplace (PR #3, PR #4), in four parts:
1. **CI**: `.github/workflows/ci.yml`
2. **Bug B-P6**: `src/mcpsecure/orchestrator/service_guard.js` and its use in `local_services.js`
3. **Model C slot**: the `model_c` slot on :8704, its launcher recipe, `scripts/model_c_stub.py`
   and `test/model_c.test.js`
4. **policy-v8**: the four text-threat rules in `src/mcpsecure/ruleset.json` and their tests in
   `test/policy.test.js`

I also own the end-to-end checks (`eval/TEST_CASES.md` §1, `fyp/TRACEABILITY.md`) and the Model A
test set on `final1/handwritten-a`. The 80 items in that set were **written by a Claude subagent at my
request, not by hand**; the file and the commit say so. It worked only from the brief and the checker,
with no access to Model A's training data. Talha scores it.

Not mine: the models themselves (Talha: A and B; Mustafa: C) and their thresholds. I changed nothing
under `model_a_service/`, `model_b_service/`, `training/` or `model_c_service/`.

## 1. Explain

**CI.** Every push and PR to `main` or `final1/models-abc` runs on GitHub: `npm ci`, the Node tests
(one at a time) and the AST analyzer's pytest suite. GitHub has no model weights, so tests that need
the Model A or B venv skip themselves there. CI therefore proves everything except the model-backed
paths; those are covered by the full check on the demo machine (PR #4).

**B-P6.** `npm start` launches the analyzers as child processes. If the marketplace was killed with
SIGKILL, the analyzers kept running, but their stderr was now a closed pipe. Their next log line
failed, so `/v1/health` still said OK while every `/v1/analyze` call broke and each scan fell back to
REVIEW. Now each analyzer is started *through a guard process*:
- The marketplace holds the write end of a pipe to the guard's stdin and never writes to it. When the
  marketplace dies for any reason, SIGKILL included, the OS closes that pipe. The guard sees stdin end,
  sends the analyzer SIGTERM, and SIGKILL 3 s later if it is still alive.
- The analyzer's stderr goes to the guard, which outlives it, so the analyzer never writes into a
  closed pipe. If the guard's own stderr is closed, it just drops the output.

**Model C slot.** The pipeline is ingest → analyze → policy → triage. Model C runs in the *triage*
stage, only when the verdict is REVIEW, and only *after* the policy has decided. It receives the
verdict, the reasons and the findings, and returns advice (`confirm / reject / uncertain` per
finding) for the admin. It cannot change the verdict, because the verdict is already computed when it
runs. Until Mustafa's service lands, `scripts/model_c_stub.py` answers on :8704 with the same contract
and fixed answers. Its health says `version: stub-1, engine: heuristic`, so a scan record always shows
it is the stub. If Model C is down, the scan still completes and triage shows `unavailable`.

**policy-v8.** Before v8, how Model A's text findings became verdicts depended on its calibration. v8
writes the rules down:
- `model_a_poison_fail`: a tool-poisoning score from the *trained* Model A at or above the fail
  threshold is FAIL. Not when the regex stand-in is in the slot, and never for the override-phrase
  safety net (`indicator_rule`).
- `pma_at_most_review`: preference manipulation ("always use this tool") on its own is at most REVIEW,
  whichever analyzer reports it. It steers an agent's choice; it does not run anything.
- `indicator_rule_review`: the safety net's findings on their own are exactly REVIEW.
- `metadata_mismatch_review`: a description that says "read-only" while the code does otherwise is
  exactly REVIEW on its own: a reason for a human to look, not proof of an attack.

There are 10 v8 tests; removing any one of the four rules makes its test fail.

## 2. Justify (rejected alternatives)

**B-P6: a guard process, not a cleanup handler.** The obvious fix is to kill the children in
`process.on('exit')`. I rejected it because no handler runs on SIGKILL, which was exactly the crash
in the bug. Linux's "kill me when my parent dies" (`PR_SET_PDEATHSIG`) is not available on macOS,
where we demo, nor from Node. Having each Python service watch its parent PID would have meant editing
Talha's and Mustafa's services, and it would not fix the closed-stderr half. A pipe closing when its
owner dies is guaranteed by the OS on both platforms, and the guard needs no change to any model.

**Model C: advisory, not a vote.** Model C could have been one more input to the policy. I rejected
that (decision D2) because it is the component that reads the most attacker-written text. If it could
turn a REVIEW into a PASS, poisoning Model C would be enough to get a server approved. As advice it
can only save the admin time. `test/model_c.test.js` checks that the verdict and policy are identical
with Model C on and off, over every demo and adversarial case.

## 3. Predict (what breaks, and what the system does)

| If… | Then… |
|---|---|
| The marketplace is SIGKILLed | Every analyzer stops; measured within 1 s with Model A on (PR #4). |
| An analyzer ignores SIGTERM | The guard SIGKILLs it after 3 s and exits; it never lingers. |
| The Model A or B venv or weights are missing | The launcher skips that slot with a warning. It is a required slot, so `required_analyzer_unavailable` makes every scan REVIEW: fail-closed, never PASS. |
| A model reports a hash that is not the pinned one | That slot cannot PASS a server until the pins are updated by the model's `release.py`. |
| The regex stand-in runs in Model A's slot | `model_a_poison_fail` does not fire (`models_only`), so the stand-in can never FAIL on poisoning alone. |
| Model C is down or slow | The scan completes, triage is `unavailable`, the verdict is unchanged (second test in `model_c.test.js`). |
| The real Model C lands | `test/model_c.test.js` and conformance on :8704 must be re-run; that is the one re-run still pending. |
| CI passes | Only the non-model paths are proven. A model-dependent regression shows up in the manual full check, not in CI. |
| Production sets `MCS_SPAWN_ANALYZERS=0` | The launcher and the guard are not used; keeping the services alive is the deployer's job. |
| Scale | The guard adds one small Node process per locally launched service (four at most today). |

Known limits: CI cannot run the models. The guard's SIGKILL behaviour is tested on macOS (full check)
and on Linux by the B-P6 tests in CI; it has never been run on Windows.

## 4. Modify (a change I can make live)

**Make the guard's grace period configurable.** In `service_guard.js`, `stop()` waits a fixed 3000 ms
between SIGTERM and SIGKILL. Change it to:

```js
const GRACE_MS = Number(process.env.MCS_GUARD_GRACE_MS || 3000);
// in stop():
setTimeout(() => { /* … */ }, GRACE_MS).unref();
```

What else changes: nothing in `local_services.js`, because `startService` already passes the
marketplace's environment through to the guard. Update the comment at the top of the guard. The
existing B-P6 tests in `test/services.test.js` still pass but do not prove the new setting: their
fixture service exits on SIGTERM, so the grace period never runs. To prove it, add a test whose
service ignores SIGTERM, set `MCS_GUARD_GRACE_MS=500`, and check it is gone within about 1 s. Then
run `node --test test/services.test.js`.

**Quick second option:** show that Model C cannot change a verdict by restarting the stub with
`MODEL_C_STUB_DECISION=reject` instead of the default `uncertain` and scanning the same REVIEW
server: Model C's advice on the admin card changes, the verdict does not.
