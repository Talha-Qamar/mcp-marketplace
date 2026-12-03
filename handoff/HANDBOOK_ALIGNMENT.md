# FYP Handbook 2026 (3rd ed.): what the FYP-1 Final must show

Source: `documents/FYP-Handbook-2026.pdf` (Appendix A Stage 2, Appendix B Forms 4 and 5, §2.2, C.14).
Scope: **FYP-1 only**. This adds to the Final-1 plan and replaces nothing in it. Every member reads this.

## How the FYP-1 Final is marked (50 marks: 42.5 demo/defense + 7.5 report)
**Form 4, demo (panel):** poster 10 · previous mid/proposal actions addressed 10 · ≥60% of scope implemented 25 ·
live demo beyond the happy path 15 · testing of completed modules 10 · design evolution 10 · code quality and
buildable without its author 10 · presentation and Q&A 5.
**Form 5, report (supervisor):** report matches the demo 5 · requirements traceability 15 · design artefacts with
rationale 20 · implementation and reproducibility 20 · testing evidence 20 · evaluation plan (baselines,
benchmarks, metrics) 10.
The tool disclosure items (Form 4: 5, Form 5: 10) are not in this plan: the team adds them at the end.

**Automatic caps (§2.2) that apply to us:**
- A member who can't explain their own module → individual multiplier (1.00 / 0.85 / 0.70 / 0.50 / 0).
- Commits a member can't explain earn no credit.
- Polished diagrams without design reasoning → design marks capped at 50%.

## Own your module (C.14.1)
The panel may ask any member to show any part of the code. **The owner makes the decisions and can defend them.**
Review every change before it is merged, and decide every ⛔ point yourself. If you can't explain a change,
don't merge it. Each owner must be able to:
**explain** the module without reading the code, **justify** it against one rejected alternative,
**predict** what breaks, and **modify** it live.

## New deliverables (owner → file, on `final1/models-abc` unless stated)
| # | What | Owner | File | Form/marks |
|---|---|---|---|---|
| 1 | Ownership notes: the 4 answers above for your module, **written by you** | each member | `fyp/ownership/<name>.md` | F4 defense, multiplier |
| 2 | Test-case table: id, input, expected, actual, pass/fail, bug and fix, edge/failure cases | Muhammad (A/B/C owners add model tests) | `eval/TEST_CASES.md` | F5 20, F4 10 |
| 3 | Requirements traceability: FR/NFR → module → test id → implemented / pending, plus acceptance criterion | Muhammad | `fyp/TRACEABILITY.md` | F5 15 |
| 4 | Evaluation plan section of the FYP-1 report: baselines, benchmarks (MCPTox, MSB, 17 real-demo servers, hand-written set), metrics | Talha | `fyp/EVALUATION_PLAN.md` | F5 10 |
| 5 | Mid-evaluation actions and how each was addressed (or justified) | Talha | `fyp/MID_ACTIONS.md` | F4 10 |
| 6 | Clean-clone check: someone other than the author builds and runs from README only | Muhammad | note in `eval/TEST_CASES.md` | F4 10, F5 20 |
| 7 | Poster updated with final numbers | Talha | `documents/MCPSecure-FYP-Poster` | F4 10 |

Model-specific rules (all owners):
- Model cards and `DATASET_REPORT.md` list every pretrained backbone and dataset with its licence, and say in one
  sentence per model what remains ours (data pipeline, fine-tuning, calibration, evaluation, policy around it).
- Every model has a fallback when it is down (the policy still decides; Model C advisory → `unavailable`).
- Report failures honestly: weak spots, thin PMA data, items not checked by hand. Hiding them costs more marks than showing them.
