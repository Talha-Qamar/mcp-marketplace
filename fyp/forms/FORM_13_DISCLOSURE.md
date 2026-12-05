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
| Claude Code (Anthropic; Claude Opus 5.5) | My ownership note, `fyp/ownership/muhammad.md` (drafted from the code and the PR #3/#4 descriptions) | Core-assist | Reviewed it against the code; the module owner answers for it | Talha checked it against the code (PR #5); the claim "removing any v8 rule fails its test" was verified by removing each rule and running the tests |
| GitHub Actions | CI runs of the Node and AST test suites | Support | Wrote which suites run and on which branches | Runs on every push and PR to `main` and `final1/models-abc` |

## Talha (Models A and B, pipeline and policy)

| Tool / API / model / template used | Used in which part? | Support / core category | Student contribution beyond tool | Validation / risk control |
|---|---|---|---|---|
| Claude Code (Anthropic; Claude Opus 5.5) | Model A and Model B data builders, Kaggle training kernels, data audits, release and parity scripts, model cards | Core-assist | Set the data rules (poison from public data only; group-disjoint folds; near-duplicate removal against test text; locked tests scored once); chose what to release (Model A v1.3 over v1.2; Model B v8.3 tried and not released); reviewed every change | Unit tests; CPU-versus-Kaggle parity (max difference 1e-5); locked tests scored once; conformance; hashes pinned in `ruleset.json`. Commits credited `Co-Authored-By: Claude` |
| Claude Code (Anthropic; Claude Opus 5.5) | Model A and Model B services, marketplace pipeline and UI (scan page, Model C reason column, PR #14) | Core-assist | Defined how the analyzer contract is used, the fail-closed behaviour and the policy rules around each model; reviewed every change | Node and Python test suites, CI on every PR, 17/17 labelled real servers agree; peer-reviewed |
| Claude Code (Anthropic; Claude Opus 5.5) | Report figures (Figures 7.1, 7.2, 7.4), §7.4.2, §7.4.3, §7.5 and §7.6 text and screenshots, team hand-off briefs | Core-assist | Chose what each figure shows and the rationale; checked every number against the model cards; Model C text sent to its owner to confirm | Every number cites its source file; figures built from the repository; screenshots taken from the running system; Model C sections sent to Mustafa to confirm |
| Claude Code (Anthropic; Claude Opus 5.5) | My ownership note, `fyp/ownership/talha.md` (drafted from the model cards, `ruleset.json` and my commits) | Core-assist | Use of Claude for this note approved by my teacher; I set what it covers (the two models, their four policy rules, what went wrong) and answer for it as module owner | Every number traced to the model cards and `ruleset.json`; the §4 claim (servers/git would PASS with a 0.25 cap) checked against the scan record: all seven of its findings are capped Model B scores |
| Antigravity (Google) | Model A v1.2 build changes, smoke tests, Kaggle uploads | Core-assist | Decided the change (drop LLM-written and template rows; exclude unlabelled promotional descriptions) | Build statistics and smoke logs; uploads re-checked byte for byte against local files |
| Qwen3-4B-Instruct-2507, SmolLM3-3B (Apache-2.0); Phi-4-mini-instruct (MIT) | Offline generation of Model A PMA and neutral-twin training text (Qwen3, SmolLM3) and of the `test_pma` test text (Phi-4-mini) | Core-assist | Wrote the prompts (adapted from MPMA's strategies), the counterfactual pairing and the filters; kept the test generator out of training | Neutral twin for 97.2% of PMA rewrites; evaluated on an unseen generator and a held-out strategy; LLM-written text flagged in the model card |
| DeBERTa-v3-base (Microsoft; MIT); UniXcoder-base (Microsoft; Apache-2.0) with LoRA (PEFT) | Backbones of Model A and Model B | Core-assist | Data pipelines, fine-tuning, threshold calibration, services and policy rules | Locked and held-out tests; parity checks |
| Public datasets (MCPTox, MSB, MPMA, Lakera Gandalf/Mosscap, NVIDIA Nemotron IPI, MCP tool catalogues, GHSA/OSV, SVEN) | Training and test data for Models A and B | Core-assist | Selection, licence checks, de-duplication, group-disjoint splits, labelling rules, manual review of Model B pairs | Licences recorded in `training/DATASET_SOURCES_final1.md`; overlap checks against test sets |
| Kaggle (T4 GPUs), Hugging Face Hub, matplotlib, Mermaid, Playwright | Training compute, model and data download, figure rendering, screenshots | Support | n/a | Pinned versions and SHA-256 hashes |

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
