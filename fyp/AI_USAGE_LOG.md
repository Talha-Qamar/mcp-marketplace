# AI usage log (handbook C.8.4)

Add entries as you work, not before the defense. For CCP-relevant work, say how **you** checked the output.
CCP-relevant here = detection models, their data and evaluation, policy rules, the pipeline.

| Date | Member | Tool | Activity | Part of project | CCP-relevant? | How the output was checked |
|---|---|---|---|---|---|---|
| 2026-12-02 | Talha | Claude Code | Repo consolidation (`training/`, `STATUS.md`), baseline run | Phase 0 | No | Test suite run (341 passed), baseline file |
| 2026-12-02 | Talha | Claude Code | Model A v1 verification (tests, parity, latency) | Model A | Yes | `eval/results/model_a_v1_verify.md`; Talha to review |
| 2026-12-02 | Talha | Claude Code | Audit of A/B data balance, length bias, eval-repo leakage | Models A, B | Yes | `training/AUDIT_A_B.md`, script `training/audit_final1.py` reproducible |
| 2026-12-02 | Talha | Claude Code | A v1.2 and B v8.3 data builders and Kaggle kernels; public-data-only decision was Talha's | Models A, B | Yes | Assertions in builders, CPU smoke runs, locked-set MANIFEST check; Talha decided data rules |
| 2026-12-02 | Talha | Antigravity | Dropped LLM/template rows, excluded promotional tools, smoke tests, Kaggle uploads | Model A | Yes | Build stats, smoke logs; Claude verified uploads match local files |
| 2026-12-03 | Talha | Claude Code | Answers to Model C design questions (window size, decision rule) drafted from data; Talha approved | Model C | Yes | Length percentiles from B data (`handoff/MODEL_C_BRIEF.md`) |

TODO each member: add your own entries (Mustafa: Model C; Muhammad: hand-written set is written **without** AI by rule; integration tests).
