# FYP-1 Final: team plan from here to the presentation

Written 2026-12-03, after Models A and B were finished. Every member reads this. It sits on top of
`handoff/HANDBOOK_ALIGNMENT.md` (what Forms 4 and 5 mark) and `handoff/INTEGRATION_PREP_BRIEF.md` (Muhammad's steps).
Form content (Forms 10 and 13, tool disclosure) is **not written here**. Each place that needs it has a
placeholder, and the team fills them in after development is done.

## 1. Where we stand

Status as of 2026-12-05: everything below is merged into `final1/models-abc` and `main` (fast-forward), and
CI passes on both. Both branches are protected (PR, 1 approval, CI check).

| Part | Owner | State | Where |
|---|---|---|---|
| Marketplace, ingest, policy, attestation, UI | Muhammad (integration) | works since Mid-1; 71 of 71 Node tests pass | `main` + `final1/models-abc` |
| AST taint analyzer | Mustafa | works, pinned | `ast_taint_analyzer/` |
| Model A v1.3 (tool descriptions) | Talha | **done and locked**. Model card, test cases, parity check | `final1/models-abc` |
| Model B v8.2 (source code) | Talha | **done and released**. v8.3 tried and documented as not released | `final1/models-abc` |
| Model C (REVIEW triage, advisory only) | Mustafa | **merged (PR #6)**. Released for tool poisoning only; code threats return "uncertain" | `model_c_service/`, `training/model_c/` |
| Model A 80-item test set | Muhammad | **merged and scored**. Written by a Claude subagent, not by hand (commit `636ba81`). Results: Model A card, `TEST_CASES.md` A-E13 | `eval/model_a_ood_handwritten.jsonl` |
| Integration of C, policy rules, final checks | Muhammad | **merged (PR #3, #4)**; full end-to-end check passed 2026-12-05 | `TEST_CASES.md` §1 |
| CI/CD | Muhammad | **done**: Node tests + AST analyzer pytest on every PR and push | `.github/workflows/ci.yml` |

**Branches:**
- `final1/models-abc` holds everything from `feat/model-a`, `feat/model-b-v8`, `feat/ast-taint-analyzer`,
  `feat/pipeline-spec`, `feat/real-demo` and `main`. Those older branches have nothing that isn't in it, so they
  are history only. Don't work on them.
- **`final1/models-abc` is the team's working base until the Final. `main` stays as it is for now.** Everyone
  branches from `final1/models-abc` and merges back into it through a pull request (Talha reviews). It goes into
  `main` once the final check passes.
- `final1/model-c` and `final1/handwritten-a` were cut from an older `final1/models-abc`. Bring them up to date
  first: `git checkout <branch> && git merge origin/final1/models-abc`.

## 2. Gaps the panel will look for (from the handbook and the FYP committee's CI/CD notice)

1. **CI/CD was required from FYP-1 Mid, and the repo has none.** The committee says the panel can check each
   member's contribution in the pipeline's commit history. Fix first (Muhammad, §3.2 step 1).
2. **Commit history per member.** Current commit counts: Talha 36, Muhammad 16, Mustafa 2. Each member commits
   their own work, from their own account, in small commits with clear messages. Don't hand work to someone else
   to commit. Commits a member can't explain earn no credit (§2.2).
3. **Tagged releases.** There are no tags yet. Tag `v1.0-fyp1-final` after the final checks and the merge into `main` (Talha).
4. **Every member explains their own module live** (C.14.1): explain it, justify it against one rejected
   alternative, predict what breaks, modify it live. Each member writes `fyp/ownership/<name>.md` themselves.

## 3. Work by member

### 3.1 Mustafa: Model C
Brief: `handoff/MODEL_C_BRIEF.md` and `FINAL1_PLAN.md` Phase 3 on `final1/model-c`.
1. Dataset, training on your own Kaggle account, evaluation and bias report: `training/model_c/`,
   `model_c_service/textprep.py`. Commit as you go, not in one final push.
2. Model card (same layout as `model_b_service/MODEL_CARD.md` and `model_a_service/MODEL_CARD.md`): backbone and
   datasets with licences, what is ours, results, limitations.
3. Model C rows in `eval/TEST_CASES.md` §4.
4. Hand the weights and the service interface to Muhammad. Merge through a PR into `final1/models-abc` once CI passes.
5. `fyp/ownership/mustafa.md` (Model C and the AST analyzer), written by you.

### 3.2 Muhammad: integration, CI/CD, final checks, UI and demo
Brief: `handoff/INTEGRATION_PREP_BRIEF.md`. Branch `final1/integration` from `final1/models-abc`.
1. **CI/CD first.** Add a GitHub Actions workflow that runs on every push and pull request:
   `npm ci`, `npm test` (the Node tests), and the AST analyzer's pytest (install it with
   `pip install -e "ast_taint_analyzer[dev]"`, where pytest is a dev extra). Tests that need the model services already skip themselves when the venvs aren't installed, so a
   plain CI job runs the rest. A second job that installs Model B, whose adapter is in git, would let the
   demo-verdict tests run in CI too. Model A's weights (715 MB) stay out of git. Add the status badge to
   `README.md`. Run the workflow on pushes and PRs to `final1/models-abc` and `main`. Turn on branch protection for both: merge by PR only, CI must pass.
   - **Deployment:** `[decide as a team: what "deployment" means for us (a hosted demo instance, or a release
     artefact built by CI). Write it here once decided.]`
2. **Hand-written Model A set:** about 80 items, written by hand (the brief says why). Push to `final1/handwritten-a`.
   Talha scores v1 vs v1.3 on it.
3. **Bug B-P6** in `eval/TEST_CASES.md`: analyzers started by `src/mcpsecure/orchestrator/local_services.js` keep
   running after the parent exits. Their health check still answers, but every scan request then fails. Stop the
   child processes on exit, and make each service survive a closed stderr. Add a test.
4. **Model C integration:** service on :8704 (stub first, then Mustafa's weights), launcher recipe, UI card, and the
   two required tests: verdict identical with Model C on and off; Model C down → scan completes, triage
   `unavailable`, verdict unchanged.
5. **Text-threat policy rules** (Phase 4.3): Model A poison ≥ fail → FAIL; PMA alone → at most REVIEW;
   `indicator_rule` / `metadata_mismatch` alone → REVIEW. Bump `policyVersion` and add cases to `test/policy.test.js`.
6. **Full final check of the whole pipeline**, with A, B, C and AST all running:
   `npm test`, `npm run conformance` for every analyzer, `npm run test:e2e`, `npm run eval:adversarial`,
   `node scripts/verify_real_demo.js` (17 of 17 expected). Record results in `eval/TEST_CASES.md` §1.
7. **Clean-clone check:** a member who didn't write the code follows `README.md` alone on a fresh machine or
   folder. Every missing step becomes a README fix. Record the result in `eval/TEST_CASES.md` §1.
8. **UI for the demo:** the scan page shows each analyzer's result (AST, A, B, C) with its evidence; the admin
   review queue shows REVIEW items with Model C's advice marked as advisory. No hard-coded demo results: the
   panel caps hard-coded demos (Form 4).
9. `fyp/TRACEABILITY.md` (requirement → module → test id → status → acceptance criterion) and
   `fyp/ownership/muhammad.md`, written by you.

### 3.3 Talha: merge, evaluation, report sections, poster
1. Review and merge the teammates' PRs into `final1/models-abc`. Merge it into `main` (fast-forward) after the final check.
2. Score the hand-written set (v1 vs v1.3) once it lands. Add it to the Model A card and `TEST_CASES.md` A-E13.
3. `fyp/EVALUATION_PLAN.md`: FYP-2 baselines, benchmarks (MCPTox, MSB, 17 real servers, hand-written set,
   all-advisory run), metrics, and the planned FYP-2 fixes (server-level check for Model A, pre-registered threshold
   rule for Model B).
4. Mid-evaluation actions → **Form 10 placeholder** (§6).
5. Poster with final numbers. Tag `v1.0-fyp1-final` after Muhammad's final check passes.
6. `fyp/ownership/talha.md` (Models A and B), written by you.

### 3.4 Everyone
- Record the demo video together, after the final check passes (§5).
- Rehearse the presentation with a timer: 5–7 minutes, every member speaks about their own module.

## 4. Order of work

| Step | What | Who | Needs |
|---|---|---|---|
| 1 | Bring `final1/model-c` and `final1/handwritten-a` up to date with `final1/models-abc` | Mustafa; Muhammad | — |
| 2 | CI/CD workflow + branch protection | Muhammad | step 1 |
| 3 | Hand-written set; Model C training | Muhammad; Mustafa | in parallel |
| 4 | B-P6 fix; C stub + integration; policy rules | Muhammad | step 2 |
| 5 | Model C weights into the service | Mustafa → Muhammad | C trained |
| 6 | Full final check + clean-clone check | Muhammad (+ one other member for clean clone) | steps 4–5 |
| 7 | Merge into `main`, tag release; demo video; slides; report | Talha; all | step 6 |

Deadlines: `[add the FYP-1 Final date and the date for each step]`.

## 5. Live demo (5–7 min talk, then demo)

Demo beyond the happy path (Form 4: robustness 15, testing 10). Suggested script:
1. **Clean server → PASS:** an official reference server (for example `modelcontextprotocol/servers` time).
2. **Known-vulnerable release → FAIL:** for example `BurtTheCoder/mcp-maigret @ v1.0.12` (command injection,
   GHSA-2g7v-hghf-grg4). Show the flagged function is the one the official fix changed. Then the patched release
   `v1.0.13` → PASS.
3. **Poisoned tool description → FAIL (Model A):** the `<IMPORTANT>` read-`~/.ssh/id_rsa` example. A
   preference-manipulation description → REVIEW only.
4. **REVIEW → admin queue:** Model C's advice is shown as advisory. The admin decides.
5. **Failure case:** stop one analyzer live. The scan still completes and goes to REVIEW, never PASS.
6. **Bait-and-switch:** a new version that changes tool descriptions after approval is caught.

Backup: a recorded video of the same script, kept on two devices and online. `[link to the demo video]`

## 6. Final presentation slides (committee guidelines)

| # | Slide | Content | Owner |
|---|---|---|---|
| 1 | Project poster | the updated poster | Talha |
| 2 | Mid-evaluation feedback and actions taken | **`[Form 10: Panel Action Register — to be completed by the team after development]`** | Talha |
| 3 | Iteration plan | FYP-1 iterations done, FYP-2 iterations planned | all |
| 4 | Current iteration and work completed | pipeline; AST; Models A, B, C; policy; UI; CI/CD; test results | each owner, own part |
| 5 | Forms 10 and 13 | **`[Form 10 — to be completed by the team]`** · **`[Form 13: External Tool / API / GenAI Disclosure Sheet — to be completed by the team]`** | all |
| 6 | Live demo | §5 script; video as backup | Muhammad leads |

## 7. FYP-1 report (Form 5, prepared alongside Form 4)

| Section | Form 5 item (marks) | Source in the repo |
|---|---|---|
| Implemented system (matches the demo) | report matches demo (5) | `README.md`, `STATUS.md` |
| Requirements and traceability | traceability (15) | `spec/PIPELINE_SPEC.md`, `fyp/TRACEABILITY.md` |
| Design artefacts with rationale, and design evolution since Mid | design (20) | architecture and flow diagrams; `MODEL_B_REPORT.md` §12.1 (v8.3); `eval/results/model_a_v13_compare.md` (v1 → v1.2 → v1.3) |
| Implementation and reproducibility | implementation (20) | `README.md`, model cards, `release.py` + parity checks, Kaggle kernels |
| Testing evidence | testing (20) | `eval/TEST_CASES.md` (inputs, expected/actual, bugs and fixes, edge cases), CI runs |
| FYP-2 evaluation plan | R&D continuation (10) | `fyp/EVALUATION_PLAN.md` |
| Tool / API / GenAI disclosure, risks and limitations | disclosure (10) | **`[Form 13 — to be completed by the team after development]`**; limitations from each model card |

## 8. Research backing (papers kept locally in `documents/research_papers/`, not in git)

**Already there,** and mapped to what we did (`documents/research_papers/README.md`):
- MPMA (AAAI 2026): direct and LLM-written preference manipulation.
- Faghih et al., Tool Preferences (EMNLP 2025): published edit phrases.
- MSB (ICLR 2026): attack taxonomy and the out-of-distribution set.
- Kaushik et al. (ICLR 2020): counterfactual pairs.

All of this backs Model A's PMA data.

**Added 2026-12-05** for Models A and B (local copies and the mapping in `documents/research_papers/README.md`).
Model C's papers are still to add (Mustafa):

| Paper | Backs |
|---|---|
| MCPTox (Wang et al., AAAI 2026) | Model A's main poisoning dataset and test set |
| DeBERTaV3 (He et al., ICLR 2023) | Model A backbone |
| UniXcoder (Guo et al., ACL 2022) | Model B backbone |
| LoRA (Hu et al., ICLR 2022) | Model B fine-tuning |
| SVEN (He and Vechev, CCS 2023) | one of Model B's data sources |
| PrimeVul, "Vulnerability Detection with Code Language Models: How Far Are We?" (Ding et al., ICSE 2025) | vulnerable/fixed function pairs and realistic evaluation (Model B's fixed twins and pair accuracy) |
| Saito and Rehmsmeier, PLOS ONE 2015 (precision-recall vs ROC on imbalanced data) | PR-AUC as the main metric |
| Model C's backbone and method papers | Model C (Mustafa) |

Public datasets (Lakera Gandalf and Mosscap, NVIDIA Nemotron IPI, MCP tool catalogs) are cited through their
dataset cards, with licences, in the model cards.
