# FYP Handbook 2026 (3rd ed.): what Final-1 must show

Source: `documents/FYP-Handbook-2026.pdf` (Appendix A Stage 2, Appendix B Forms 4, 5 and 13, §2.2–2.3, C.8, C.14).
This adds to the Final-1 plan and replaces nothing in it. Every member reads this.

## How the FYP-1 Final is marked (50 marks: 42.5 demo/defense + 7.5 report)
**Form 4, demo (panel):** poster 10 · previous mid/proposal actions addressed 10 · ≥60% of scope implemented 25 ·
live demo beyond the happy path 15 · testing of completed modules 10 · design evolution 10 · code quality and
buildable without its author 10 · tool/API/GenAI ownership defense 5 · presentation and Q&A 5.
**Form 5, report (supervisor):** report matches the demo 5 · requirements traceability 15 · design artefacts with
rationale 20 · implementation and reproducibility 20 · testing evidence 20 · FYP-2 evaluation plan 10 ·
tool/GenAI disclosure 10.

**Automatic caps (§2.2) that apply to us:**
- Core use of GenAI or a pretrained model that we don't disclose → tool-use item = 0, plus an integrity referral.
- A member who can't explain their own module → individual multiplier (1.00 / 0.85 / 0.70 / 0.50 / 0).
- Commits a member can't explain earn no credit.
- Polished diagrams without design reasoning → design marks capped at 50%.

## AI-assisted, not AI-led (C.8)
We use Claude Code and Antigravity heavily. That is allowed and not penalised **if disclosed**, but the
handbook requires *assisted* development: **the owner makes the decisions and can defend them**.
- An agent may draft code, tests and docs. The owner reviews every diff before it is merged and decides
  every ⛔ point. If you can't explain a change, don't merge it.
- Each owner must be able to do the four things in C.14.1 for their module: **explain** it without reading the
  code, **justify** it against one rejected alternative, **predict** what breaks, and **modify** it live.

## New deliverables (owner → file, on `final1/models-abc` unless stated)
| # | What | Owner | File | Form/marks |
|---|---|---|---|---|
| 1 | Tool/API/GenAI disclosure sheet: every tool, model and dataset; Support / Core-assist; what we added; how we validated | Talha (all add rows) | `fyp/DISCLOSURE_FORM13.md` | F5 10, F4 5 |
| 2 | AI usage log, updated as you work: activity, where, and for CCP-relevant parts how the output was checked | **each member** for their own work | `fyp/AI_USAGE_LOG.md` | F5 10 (countersigned by supervisor) |
| 3 | Ownership notes: the 4 C.14.1 answers for your module, **written by you, not by an agent** | each member | `fyp/ownership/<name>.md` | F4 defense, multiplier |
| 4 | Test-case table: id, input, expected, actual, pass/fail, bug and fix, edge/failure cases | Muhammad (A/B/C owners add model tests) | `eval/TEST_CASES.md` | F5 20, F4 10 |
| 5 | Requirements traceability: FR/NFR → module → test id → implemented / pending, plus acceptance criterion | Muhammad | `fyp/TRACEABILITY.md` | F5 15 |
| 6 | FYP-2 evaluation plan: baselines, benchmarks (MCPTox, MSB, 17 real-demo servers, hand-written set), metrics | Talha | `fyp/FYP2_EVALUATION_PLAN.md` | F5 10 |
| 7 | Mid-evaluation actions and how each was addressed (or justified) | Talha | `fyp/MID_ACTIONS.md` | F4 10 |
| 8 | Clean-clone check: someone other than the author builds and runs from README only | Muhammad | note in `eval/TEST_CASES.md` | F4 10, F5 20 |
| 9 | Poster updated with final numbers | Talha | `documents/MCPSecure-FYP-Poster` | F4 10 |

Model-specific rules (all owners):
- Model cards and `DATASET_REPORT.md` list every pretrained backbone and dataset with its licence. Pretrained
  backbones are **Core-assist**: we add the data pipeline, fine-tuning, calibration, evaluation and the policy
  around them. Say this in one sentence per model ("what remains ours").
- Every model has a fallback when it is down (the policy still decides; Model C advisory → `unavailable`).
- Report failures honestly: weak spots, thin PMA data, items not checked by hand. Hiding them costs more marks than showing them.
