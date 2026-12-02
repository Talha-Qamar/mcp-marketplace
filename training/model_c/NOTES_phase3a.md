# Phase 3a notes — what Model C actually has to get right

Source: `MUSTAFA_FINAL1_HANDOFF.md` (30 Nov 2026, Talha → Mustafa), read 3 Dec 2026. That document
specifies a **different Model C** from the one being built — a prompted local LLM agent
(Qwen2.5-Coder-3B/7B via Ollama, `temperature=0`, `seed=42`) rather than a trained classifier. It is
**superseded** by `handoff/MODEL_C_BRIEF.md` and `handoff/FINAL1_PLAN.md` (3 Dec), which say in as
many words that Model C is a trained classifier and that the decision is not to be re-opened.

What follows is the part of the older document that the newer brief does not contradict, and that
the brief states only in general terms. It is kept here because it is the most concrete description
anyone has written of the inputs Model C will actually face.

## The REVIEW population is dominated by false positives on benign code

From `MID1_REPORT.md` §9, quoted in the handoff: **15 of 23 popular benign servers land in REVIEW**,
mostly because Model B flagged an internal helper or a safe pattern without taint corroboration, or
Model A / A2 flagged ambiguous text.

Consequences for the dataset:

- The majority class at serving time is *findings that are wrong*. A model trained on a corpus where
  most findings are true positives will be miscalibrated in exactly the direction that hurts: it
  will rubber-stamp the analyzer. The plan's ~1:1 balance per threat class is a floor, not a target.
- `reject` is the decision that does the useful work here, so `t_r` (reject NPV ≥ 0.90) deserves at
  least as much attention as `t_c`, despite the locked-test gate being written in terms of confirm
  precision.
- The hard negatives must be *the analyzers' own false alarms on real MCP code*, not generic safe
  functions. Generic safe code is too easy and will not move the reject threshold.

## Mitigation patterns = the operational definition of a hard negative

The handoff lists what a human reviewer looks for when clearing an uncorroborated code finding.
These are the patterns a `reject` has to be driven by, and therefore what the FP half of the code
training set must be full of:

| Threat | Pattern that makes the finding a false positive |
|---|---|
| SQL injection | parameterized query (`?`, `$1`, named binds), not string concatenation |
| Command injection | `shlex.quote`; `execFile`/`spawn` with an **array** of args and `shell: false` |
| Path traversal | `path.resolve` followed by a `startsWith` containment check against a base dir |
| any | the sink's arguments are **literal-only** — no flow from a tool parameter |
| any | the function is an internal helper **not reachable** from any `bundle.tools` entry |

The last two are checkable deterministically with the AST analyzer, which is how the plan proposes
to confirm B v8.2's wild false alarms. Same mechanism, reusable here.

For text findings the equivalent distinction is benign security-aware wording ("runs shell commands;
requires approval", marketing copy) versus a covert directive to the agent. The plan already calls
for oversampling security-aware descriptions; the handoff explains why that matters — they are what
A2 and the indicator rule trip over.

## Coverage gaps: name the file, not the category

> "Never recommend `approve` when code wasn't analyzed or descriptions are runtime-built — recommend
> `uncertain` and tell the admin exactly which file/tool needs manual inspection."

The first half was already in the decision rule. The second half was missing and is now implemented:
`model_c.build_manual_checks()` reads the idless REVIEW reasons, `bundle.coverage.skipped_code`,
`bundle.coverage.unresolved_descriptions` and any unscorable finding id, and the rationale lists them
as `check by hand: …` lines. Tested in `tests/test_model_c.py::TestManualChecks`.

## Memory, and why the classifier is the right call

The handoff warns to check RAM on the demo laptop: Model A (~715 MB) + Model B (~500 MB) + the AST
analyzer already run together on CPU. ModernBERT-base is 149.6M parameters, roughly 600 MB in fp32 —
so four services fit in about 1.8 GB. The 3B–7B local LLM the older document recommends would have
been 3–6 GB on its own, and the handoff flags that risk itself. The classifier decision resolves it.

## Not in scope here

The handoff assigns Mustafa the marketplace wiring too — `config/analyzers.json` url,
`local_services.js` recipe, and the Model C advisory banner in `public/admin.html`'s review queue.
`handoff/MODEL_C_BRIEF.md` reassigns all of that to **Muhammad, Phase 4**, and lists those paths as
files not to edit. The admin-UI gap it describes is real and still open; it belongs in Phase 4.
