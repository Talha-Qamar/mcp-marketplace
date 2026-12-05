# Form 10: Panel Action Register

FYP Handbook 2026, Appendix B. The carried record of panel/supervisor feedback; updated before every
evaluation. Later evaluations score whether this register was addressed **with evidence**, not whether
every old comment is repeated.

> **Skeleton — the team must reconcile this against the actual FYP-1 Mid panel/supervisor sheet.**
> Owner: Talha (per `handoff/FINAL1_TEAM_PLAN.md` §6). The items below are drawn from the repo's own
> record of that evaluation — `MID1_REPORT.md`, `FINAL1_TEAM_PLAN.md` §2 ("gaps the panel will look for,
> from the FYP committee's CI/CD notice"), and `handoff/HANDBOOK_ALIGNMENT.md` — so the wording is ours,
> not the panel's. Fill in the real "Raised at" dates, correct any wording, and leave **Panel status**
> for the panel. `Status`: Open / Done / Partly / Rejected.

| Action ID | Raised at | Required action / criticism | Owner(s) | Due by | Status | Evidence link / note | Panel status |
|---|---|---|---|---|---|---|---|
| A1 | FYP-1 Mid — FYP committee CI/CD notice | No CI/CD in the repo, though it was required from FYP-1 Mid; the panel checks each member's contribution in the pipeline's commit history | Muhammad | FYP-1 Final | **Done** | `.github/workflows/ci.yml` runs `npm ci`, Node tests and the AST pytest suite on every push/PR to `main` and `final1/models-abc`; CI badge in README; PR #3 | |
| A2 | FYP-1 Mid — committee (§2.2) | Each member's contribution must be visible as their own small, clearly-messaged commits from their own account; work must not be hand-committed by others | All | FYP-1 Final | Partly | per-member `git log`; counts tracked in `FINAL1_TEAM_PLAN.md` §2; _verify each member's history before the demo_ | |
| A3 | FYP-1 Mid — committee | No tagged releases; tag the FYP-1 final state | Talha | at merge to `main` | Open | plan: tag `v1.0-fyp1-final` after the final checks and the merge (`FINAL1_TEAM_PLAN.md` §2) | |
| A4 | FYP-1 Mid — C.14.1 | Each member must own and **explain their module live** (explain / justify / predict / modify) and write `fyp/ownership/<name>.md` themselves | All | FYP-1 Final | Partly | `fyp/ownership/muhammad.md` (PR #5), `fyp/ownership/mustafa.md` (`final1/model-c`); Talha's note pending; live-explain practice still to do | |
| A5 | FYP-1 Mid — scope (deferred at Mid 1) | Model A (tool-description text threats) was out of scope / switched off at Mid 1 | Talha | FYP-1 Final | **Done** | Model A v1.3 integrated; policy-v8 text rules in `ruleset.json`; `model_a_service/` + pinned hash; full check `eval/TEST_CASES.md` §1.1c | |
| A6 | FYP-1 Mid — scope (deferred at Mid 1) | Model C triage was not built at Mid 1 | Mustafa | FYP-1 Final | **Done** | Model C v1 (PR #6), `model_c_service/`; advisory-only (FR-5.8); conformance + parity verified, `eval/TEST_CASES.md` §1.6 | |
| A7 | FYP-1 Mid — Model B review | Model B weaknesses to carry into FYP-2: path/SSRF weakest, the model often still scores the *fixed* function high, single-reviewer labels, and training/eval repo overlap | Talha | FYP-2 | Open (carry forward) | `MID1_REPORT.md` §4.5, §9; leakage check §8.2; improvement plan §10; `fyp/EVALUATION_PLAN.md` | |

_Add any further items from the panel/supervisor sheet that are not captured above (e.g. poster,
report, or demo-specific comments)._
