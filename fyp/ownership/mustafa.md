# Ownership notes — Model C (Syed Mustafa, 23i-0661)

Module: `model_c_service/` (port 8704) and `training/model_c/`.
Scope: the verification model and its service. The marketplace wiring, policy rules and admin UI
are Phase 4 (Muhammad); Models A and B are Talha's.

---

## 1. Explain — what it does and why it exists

**The problem.** The scanner's verdict is PASS, REVIEW or FAIL. FAIL and PASS are cheap; REVIEW is
not, because a human has to read the evidence and decide. Mid-1 measured where that cost lands:
**15 of 23 popular benign servers end up in REVIEW**, mostly because Model B flagged an internal
helper or a safe pattern that no taint analyzer corroborated. So the REVIEW queue is dominated by
the other analyzers being wrong, and the reviewer's real job is separating those from the genuine
hits.

**What Model C does.** It audits findings the other analyzers already raised. One example is *one
finding*, not one server. The input is the claimed threat plus the evidence for it — the handler
function with comments stripped, or the tool description and its parameter descriptions. The output
is the calibrated probability that the finding is a true positive, turned into `confirm` (p ≥ `t_c`),
`reject` (p ≤ `t_r`) or `uncertain` in between. For the server as a whole it emits a `recommendation`
the admin reads: `reject`, `approve` or `uncertain`, with a rationale listing every finding, its
decision and its probability.

**What it deliberately is not.** It is not a detector — it never sees a server that was not already
flagged. It is not an auto-approver — `approve` is a recommendation to a person. And it never
changes a verdict. Three things enforce that rather than merely assert it: the pipeline runs it
*after* the policy has already decided; the registry marks it `required: false`, so if it is down
the scan still completes and the verdict is unchanged; and the service returns `findings: []`
always, because a finding is the thing a policy rule can act on and an advisory must not be one.

**Why it is believable.** The claim that makes Model C worth having is that it is *independent* of
the analyzers it audits — otherwise it just repeats their mistakes with extra confidence. Three
things buy that independence:

1. **A different backbone.** ModernBERT-base, where A is DeBERTa-v3 and B is UniXcoder.
2. **It is never told what the analyzer thought.** The input carries the threat, the tool signature
   and the evidence — and no score, no severity, no analyzer id, no summary, no finding id. Two
   findings that differ only in score build a byte-identical input. That is enforced in
   `textprep.build_input`, not somewhere downstream, and seven tests hold the line.
3. **Disjoint data.** C's training data must not overlap A's or B's training *or* test data,
   checked on four keys — repo, commit SHA, normalised-code hash, and word 5-gram Jaccard ≥ 0.8 —
   with the builder failing outright if any overlap survives.

Severity is used once, in the server-level rule, read off the policy's finding. It never enters the
model's input.

**The server-level rule**, in precedence order `reject > uncertain > approve`:

- **reject** — any finding that drove the REVIEW is confirmed at severity ≥ medium.
- **approve** — every such finding was rejected, *and* the REVIEW came only from findings.
- **uncertain** — anything else.

A REVIEW reason that cites no finding at all — insufficient coverage, an unavailable analyzer, a
description built at runtime — can never be cleared by a finding-level model. It therefore rules out
`approve`, but it does **not** soften a confirmed serious finding into `uncertain`. When that
happens the rationale says so and names the exact file or tool a person still has to open, because
telling a reviewer "there is a coverage gap" without saying where only moves the work.

---

## 2. Justify — the alternative I rejected

**The alternative: a prompted local LLM.** The earlier plan (`MUSTAFA_FINAL1_HANDOFF.md`, 30 Nov)
specified Model C as a local small LLM agent — Qwen2.5-Coder-3B or 7B-Instruct via Ollama, at
`temperature=0`, `seed=42`, producing structured JSON — combined with deterministic pre-checks. It
is an appealing design: no training, no dataset to build, and it produces a readable rationale for
free. I rejected it for four reasons, in increasing order of how fatal they are.

**It does not fit the machine.** Model A is about 715 MB and Model B about 500 MB, and both already
run on CPU alongside the AST analyzer during a demo. A 3B model is roughly 3–6 GB on top of that.
ModernBERT-base is 149.6M parameters, about 600 MB, which keeps all four services under ~1.8 GB. The
30 Nov document raises this risk against its own recommendation.

**It cannot be calibrated.** The acceptance criteria are numeric: `t_c` chosen so out-of-fold confirm
precision ≥ 0.90, `t_r` so reject NPV ≥ 0.90, with a reported uncertain rate and ECE. Those are
properties of a score distribution. A prompted LLM emits a label, not a calibrated probability, so
there is no threshold to fit and no honest way to report those numbers.

**It cannot be pinned.** The project's determinism claim is that the same input yields the same
verdict, and every analyzer records an `artifact_hash` so a verdict always names the exact model that
produced it. A fine-tuned checkpoint hashes to a fixed value and can be parity-checked to 1e-3
between the training machine and the laptop. A prompted model at `temperature=0` still drifts across
runtime, quantisation and template changes, and "we set the seed" is not a hash.

**Independence becomes unprovable.** The whole justification for Model C is that its errors are not
A's and B's errors. For a trained classifier I can prove that by construction: here are the 792 repos,
741 advisories and 53,575 code hashes it was forbidden to see, and here is the builder that fails if
one slips through. For a general-purpose LLM I cannot say what was in its pretraining corpus, so the
central claim degrades from "demonstrated" to "assumed".

**What the alternative was actually right about.** Its list of mitigation patterns — parameterized
queries, `shlex.quote`, `execFile` with array arguments and `shell: false`, `path.resolve` plus a
`startsWith` containment check, literal-only sink arguments, helpers unreachable from any tool — is
the best description anyone wrote of *why* a finding is a false positive. I kept it, as the
operational definition of the hard negatives the training set has to be full of
(`training/model_c/NOTES_phase3a.md`). The design was rejected; the domain knowledge in it was not.

---

## 3. Predict — what breaks, and what the system does

| Change | What happens | Designed response |
|---|---|---|
| `transformers` version drifts from the training image (5.20.2) | tokenization or modelling changes, local scores stop matching Kaggle | `parity_check.py` fails the release. It also fails on a score that stays inside 1e-3 but crosses `t_c` or `t_r` — a small drift that flips a decision is still a blocker |
| Weights missing | — | hard exit at start-up naming the fix; never a silent fallback. `MODEL_C_STUB=1` gives a stand-in that reports `engine: heuristic`, version `model-c-v0-stub`, and stamps a warning into every result |
| Model C down or absent | nothing to triage | slot is `required: false`; scan completes, triage records `unavailable`, **verdict unchanged**. Fail-closed is unaffected: a missing *required* analyzer still means REVIEW, never PASS |
| REVIEW raised with no finding (coverage gap, dead analyzer, runtime description) | nothing to score | `uncertain`, never `approve`, plus a `check by hand:` line naming each file or tool |
| A finding id drove REVIEW but is not in `context.findings` | cannot be scored | status `partial`, the id is listed as unscorable, and `approve` is ruled out |
| Handler longer than 4 × 1024 tokens | tail is not read | measured: affects under 1% of Model B's functions. Because windows are max-pooled, a payload in an unread window is missed — a real and stated limitation, not a handled case |
| More than 200 findings in one scan | latency would grow without bound | capped at 200, status `partial`, the rest unscored and `approve` ruled out |
| A threat class the model was not trained on (PMA, if that data stays thin) | no reliable score | the plan's fallback: return `uncertain` for that class and report the gap openly rather than quote a number from a handful of examples |
| Training data accidentally overlaps A's or B's | C learns to agree with them and the independence claim collapses | the four-key overlap check **fails the build**. This is the failure that would be worst and least visible, which is why it is a build error and not a warning |
| A benign server is wrongly confirmed | a reviewer sees `reject` on something safe | it is advisory — a human still decides, and nothing is signed on Model C's say-so. The bias checks exist to measure this: pairwise vulnerable-vs-its-own-fix accuracy, identifier-renaming counterfactuals, and the false-confirm rate on security-aware benign descriptions |
| Model C rubber-stamps the analyzer | headline accuracy looks fine and the model is worthless | measured directly as the disagreement rate with the source analyzer on its known false positives. High accuracy with low disagreement is a failure, and the report must say so |

### 3a. The failures that actually happened

The table above is what I predicted. This is what occurred while building Phase 3a, and it is worth
recording separately because the pattern is not the one I expected. I predicted failures that would
*announce themselves* — a parity mismatch, a missing weight file, a build error. Every real one was
silent, and most were caught by something other than the test that should have caught them.

| What broke | Why nothing noticed | What found it |
|---|---|---|
| Overlap keys 3 and 4 (content hash, 5-gram) stopped matching for every code row the moment rows gained a `text` field — the hash covered the `[THREAT] … [EVIDENCE]` header, so a candidate could never equal the same code in A's or B's data | the check still ran, still reported "clean on all four keys", and clean is what success looks like | a test written for *unrelated* removal logic kept passing when it should have failed |
| Every hard negative would have been dropped: advisory rows are paired so their positives already have negatives, and trimming the two sides to equal length compared unpaired positives (none) against unpaired negatives (all of them) | the build succeeded and the folds were balanced; the most valuable source was simply absent | running `balance()` on a stand-in of the real data shape before the harvest landed |
| 14 rows from three repositories in Model C's **own locked test** went into training | those repos are in neither A's nor B's data, so no existing key list named them | the gate, after I added the locked test to it — my own manual check had missed them, because it compared against the 17 real-demo servers and not run7gpu's other 54 |
| The model was going to be trained on empty evidence: the bundle shape handed to `textprep` used `path` for `file` and a function *name* where a line *span* was expected | every one of those is a lookup that returns nothing rather than raising, so rows came out as headers with no evidence — which trains fine and teaches the threat name | adding a different gate, which crashed on a type mismatch and made me read the formatter's actual signature |
| Model A's tool-catalog exclusion matched nothing: the catalogs key on a publisher domain and an npm package, the registry on a reverse-DNS namespace, so `compare.ac` never met `ac.compare` | an exclusion that matches nothing reports a clean result, identical to an exclusion that works | measuring how many rows it removed instead of trusting it — 33.5%, where I had been assuming the declaration was enough |
| A network error during a harvest was cached as `null`, which is indistinguishable from "GitHub says this does not exist" | one dropped connection becomes one permanently missing row, with nothing to show it ever existed | thinking about what closing a laptop lid mid-run would do |

Two conclusions I did not hold at the start.

**A clean result from a comparison that cannot match is not a clean result.** Three separate bugs
had this shape — the catalog keys, the locked-test URL-versus-slug check, and the content hash
covering the header. In each case the code ran, found nothing, and reported success. The habit that
caught them was asking "how many did this remove?" rather than "did this pass?", and a comparison
that removes zero deserves the same suspicion as one that removes everything.

**My own tests agreed with two of the bugs.** The balancing test asserted that all unpaired
negatives were dropped, because I wrote the test against the behaviour instead of against the
requirement. A green suite is evidence that the code does what the tests say, which is a weaker
claim than it feels like. The gates that actually earned their place were the ones that assert a
*property* — "the input must not change when the analyzer's verdict is attached" — rather than a
symptom, because a property cannot be satisfied by accident.

The failure I would still watch first is the one at the end of §3's table: **Model C rubber-stamping
the analyzer**. Everything above is caught by a test or a gate now, and the six real bugs in §3a all
turned out to be findable once I asked the right question of them. That one is different in kind —
it produces a good accuracy figure, a passing gate and a useless model, and the only thing that
exposes it is deliberately measuring the disagreement rate on the analyzer's own false positives.
Which is why `RESULTS_model_c_v1.md` reports that number next to the headline one rather than
underneath it.

---

## 4. Modify — one change I could make live

**Change: move the confirm threshold `t_c`.** Say confirm precision on the locked test comes in
below the 0.85 gate. The obvious lever is raising `t_c` so the model confirms less and is right more
often. It is one number in `model_c_config.json`.

**What has to move with it:**

1. `model_c_config.json` is inside the hashed artifact, so `artifact_hash` changes. `/v1/health`
   reports the new hash, and every scan record from then on names it.
2. The parity fixture stores the Kaggle probability per example and `parity_check.py` re-derives the
   decision from it. Moving `t_c` flips decisions near the boundary, so the check fails until the
   fixture is regenerated by `release.py`.
3. `RESULTS_model_c_v1.md` and `MODEL_CARD.md` have to be re-reported: confirm precision, recall and
   the uncertain rate are all *defined at* `t_c`, so every one of those numbers is stale.
4. Raising `t_c` raises the uncertain rate, which pushes work back onto the human reviewer. That is
   the actual trade, and it belongs in the report rather than being quietly absorbed.
5. **The thing I must not do:** tune `t_c` on the locked test. The thresholds are fitted on
   out-of-fold scores precisely so the locked test stays an honest single measurement. Moving the
   threshold until the locked number looks good converts it into a training signal and the reported
   figure stops meaning anything. If the gate fails, the brief says to stop and escalate — which is
   the correct response, not a quieter threshold.

**A second, larger one:** falling back to CodeBERT if ModernBERT misbehaves. That is not just a name
in the config — CodeBERT's position embeddings stop at 512, so `max_len`/`stride` revert to 512/384,
single-window coverage drops from 95.5% to 85.7%, the model retrains, parity regenerates, and the
truncation limitation in the model card gets worse and must be restated.
