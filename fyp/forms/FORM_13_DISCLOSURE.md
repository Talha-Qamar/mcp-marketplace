# Form 13: External Tool / API / GenAI Disclosure Sheet

FYP Handbook 2026, Appendix B. Updated before every evaluation. Each member fills in the rows for
their own work; the declaration is signed by all three.

Categories: **Support** (tooling around the work), **Core-assist** (the tool produced part of a core
artefact; the student directed, reviewed and validated it), **Core-replacement** (the tool produced
the artefact in place of the student).

## Muhammad (integration, end-to-end tests)

| Tool / API / model / template used | Used in which part? | Support / core category | Student contribution beyond tool | Validation / risk control |
|---|---|---|---|---|
| Claude Code (Anthropic; Claude Opus 5.5) | Integration code and tests (PRs #3, #4): CI workflow, B-P6 service guard, Model C slot, stub and tests, policy-v8 rules and tests, UI evidence | Core-assist | Set the scope from the team plan (§3.2); reviewed every change and decided the design points (guard process, Model C advisory only); ran the full check with every model | 87/87 Node tests, 341 AST tests, adversarial 32/32, 17/17 real servers, conformance 4/4; CI on every PR; Talha reviewed both PRs. Commits credited `Co-Authored-By: Claude Opus 5.5` |
| Claude Code (Anthropic; Claude Opus 5.5) | Test and traceability documents: `eval/TEST_CASES.md` §1, `fyp/TRACEABILITY.md`, PR descriptions | Core-assist | Chose what to test and checked every figure against the test runs | Talha's review caught one wrong count in §1.1c (9/4/4 instead of 8/4/5), fixed in `598f382` |
| Claude subagent (Anthropic; Claude Opus 5.5) | The 80 items of the Model A test set (`eval/handwritten/items.txt`, branch `final1/handwritten-a`) | Core-assist | Wrote the brief, the five categories, counts and label scheme, and the checker (`build_handwritten.py`); the subagent produced item text against that specification, kept blind to Model A's training data, results and code | Every item passes `build_handwritten.py --check` (categories, counts, labels, length); near-duplicate check against the training pool; provenance that a Claude subagent wrote the item text is stated in the file and the commit; Talha scores Model A on it |
| Claude Code (Anthropic; Claude Opus 5.5) | My ownership note, `fyp/ownership/muhammad.md` (drafted from the code and the PR #3/#4 descriptions) | Core-assist | Reviewed it against the code; I answer for every statement in it and explain the module live | Talha checked it against the code (PR #5); the claim "removing any v8 rule fails its test" was verified by removing each rule and running the tests |
| GitHub Actions | CI runs of the Node and AST test suites | Support | Wrote which suites run and on which branches | Runs on every push and PR to `main` and `final1/models-abc` |

## Talha (Models A and B)

`[to be completed by Talha]`

## Mustafa (Model C)

`[to be completed by Mustafa]`

## Student declaration

We confirm that the above disclosure is accurate to the best of our knowledge. Hiding core tool/
API/ GenAI use may lead to mark deduction, re-defense, re-scoping or academic integrity action.

| Member | Signature | Date |
|---|---|---|
| Muhammad | | |
| Talha | | |
| Mustafa | | |
