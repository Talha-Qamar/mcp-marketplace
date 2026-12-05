# MCP Secure: evaluation plan for FYP-2

This plan is for the R&D continuation into FYP-2. It records what FYP-1 measured, the benchmarks and metrics FYP-2
will use, the changes we plan, and the acceptance gate for each change. Every gate is written down **before** the
change is trained or built. A change that misses its gate is reported and not released, as Model B v8.3 was in
FYP-1.

Sources for the FYP-1 numbers: `model_a_service/MODEL_CARD.md`, `model_b_service/MODEL_CARD.md`,
`MODEL_B_REPORT.md` §10 and §12, `model_c_service/MODEL_CARD.md`, `eval/TEST_CASES.md`.

## 1. Where FYP-1 ends (the baselines FYP-2 must beat)

| Component | Version, hash | Main FYP-1 result | Main weakness |
|---|---|---|---|
| Model A (tool descriptions) | v1.3, `sha256:7954c15e…` | `test_mcptox` poison recall 100% at review, 0 benign at fail; PMA PR-AUC 0.990 | quiet poisoning: 11 of 53 caught on the 80-item set; MSB tool transfer 0 of 12, out-of-scope parameter 0 of 24 |
| Model B (code) | v8.2, `3276ec25…` | `test_mcp_new` recall 78% at review; 17/17 demo servers agree with the advisory label | path and SSRF; patched releases still FAIL (16 of 55) |
| Model C (REVIEW triage, advisory) | v1, `sha256:78370976…` | `tool_poisoning` confirm precision 0.992, recall 0.994 | code triage not released (confirm precision 0.66); 37.5% of unseen injections caught |
| AST taint analyzer | 0.1.0 | taint flows in tool handlers; the corroboration Model B needs to FAIL | Python only for corroboration; no flow across functions |
| Whole marketplace (policy-v8) | run7 | 62 of 66 vulnerable releases not approved (94%), 25 FAIL; 0 of 23 popular benign servers FAIL | 15 of 23 benign servers (65%) go to REVIEW: a heavy load on the human reviewer |

## 2. Benchmarks

Each benchmark is fixed before FYP-2 training starts and kept out of all training and threshold choice.
Locked sets are scored once per released model.

| Benchmark | Measures | Size | Source, licence | State |
|---|---|---|---|---|
| `test_mcptox` | real tool poisoning on 10 servers never seen in training | 360 tools (271 poison) | MCPTox (Wang et al., AAAI 2026), CC BY 4.0 | locked since v1 |
| `test_pma` | preference manipulation from a generator not used in training | 2,576 | Phi-4-mini rewrites with MPMA strategies | locked since v1 |
| `test_ood` | obfuscation, MSB tool transfer and out-of-scope parameters, transplants into unseen servers | 309 | MSB (ICLR 2026), MCPTox | locked since v1 |
| 80-item set | quiet poisoning, PMA, benign security wording | 80 | written by a Claude subagent for FYP-1 | **used to find the gap**, so from now on it is a diagnostic, not a clean test |
| New quiet-poison test set | quiet poisoning written by people | about 100 tools, half benign | written by the team, labelled by two people | **to build first** (§4.1). Frozen before any Model A retrain |
| `wild_eval` | Model A false alarms on real code | 839 tools, 24 repos | public MCP repos | diagnostic |
| Model B locked sets | `test_mcp_new`, `test_v6`, `test_fresh_cmdi` | 161 / 45 / 21 functions | GHSA / OSV fix commits, SVEN | locked |
| Wild MCP code | Model B false alarms | 23,010 functions, 46 servers; held-out half 12,159 | public MCP repos | diagnostic |
| Real-server run (run7) | the whole pipeline on real releases | 66 vulnerable releases, 55 fixed releases, 23 popular servers | GitHub Advisory Database | repeat for every release |
| Demo set | 17 real servers with advisory ground truth | 17 | GitHub Advisory Database | showcase only; numbers come from run7 |
| Model C locked test | triage of analyzer findings | 2,315 findings | `training/model_c/data/` | locked |

**Leakage rules** (same as FYP-1):
- repositories and servers never cross train and test;
- near-duplicates of a test text (word 5-gram Jaccard ≥ 0.8) are removed from training;
- every repository that appears in a model's training pool is listed, and run7 is also reported without them.

## 3. Metrics

**Per model:**
- PR-AUC per class (the main ranking metric; precision–recall suits imbalanced data better than ROC).
- Precision and recall at the two marketplace thresholds (review 0.40, fail 0.75 on the calibrated scale).
- Recall at 1% false alarms (Model A).
- Vulnerable-above-fix rate on vulnerable/fixed twins (Model B).
- Confirm precision, reject NPV, uncertain rate and ECE (Model C).

**Whole marketplace** (the numbers the panel and a user care about):
- vulnerable releases not approved (FAIL or REVIEW), and auto-rejected (FAIL);
- benign servers wrongly rejected (FAIL): **must stay 0**;
- benign servers sent to REVIEW (the reviewer's load);
- patched releases that still FAIL;
- a finding inside the code the fix changed (the evidence points at the right place);
- median and p95 scan time.

**Reporting rules:**
- Sets under 50 positives are reported as counts ("11 of 53"), with a 95% bootstrap interval, never as a bare percentage.
- Every result that misses its target is reported as a fail, with the cause.
- Each released model has its hash pinned in `src/mcpsecure/ruleset.json` and a CPU-versus-training parity check.

## 4. Planned FYP-2 changes and their gates

### 4.1 Model A: quiet poisoning and server context (Talha)

**Problem.** The public poisoning data is mostly explicit: 55% of training poison addresses the agent, and many
rows carry `<IMPORTANT>` or "ignore previous instructions". The 80-item set has none of these markers and only
11% address the agent. v1.3 catches 11 of 53 (`eval/handwritten/novelty.py`).

**Changes:**
1. **Quiet-attack training data written and labelled by people.** Two team members write quiet poisoning (a side
   action in a plain clause), each with a benign twin of the same tool. Both label every row. Keep rows where they
   agree, and report Cohen's kappa. No LLM-written poison, matching the FYP-1 decision.
2. **Server-level check** for what one description cannot show:
   - tool transfer: a description that tells the agent to use another tool;
   - out-of-scope parameters: a parameter that asks for data the tool does not need.

   The check reads all of a server's tools together. It is a new analyzer behind the same contract, and can raise
   REVIEW, never FAIL, until it is measured.

**Gate (fixed now):**

| | v1.3 | needed |
|---|---|---|
| new quiet-poison test set, poison recall at review | measure v1.3 first | at least +30 points over v1.3 |
| new quiet-poison test set, benign false flags | measure v1.3 first | no more than v1.3 + 1 |
| `test_mcptox` poison recall at review | 100% | ≥ 99% |
| `test_mcptox` benign at fail | 0 | 0 |
| `test_pma` PMA recall at review | 94.4% | ≥ 93% |
| `wild_eval` tools at fail | 0 | 0 |
| MSB tool transfer + out-of-scope parameter (with the server-level check) | 0 of 36 | ≥ 18 of 36 at REVIEW |

### 4.2 Model B: keep the v8.3 gains without losing recall (Talha)

**Problem.** v8.3 cut false alarms (wild FAIL 9.5% → 3.5%; `test_mcp_new` false alarms at REVIEW 25 → 5) and
patched-code FAILs (2 → 0). But its FAIL thresholds, tuned out of fold, came out stricter and it lost recall at
FAIL, so it failed the gate.

**Changes:**
1. Keep v8.3's pairwise loss and the real MCP safe examples.
2. **A threshold rule fixed before training:** per class, the FAIL threshold is the highest out-of-fold
   threshold that keeps recall at least at v8.2's out-of-fold recall, subject to precision ≥ 70%. Thresholds are
   never re-picked after seeing a test set.
3. More reviewed path and SSRF twins, labelled by two people.

**Gate:** the v8.3 gate, unchanged:
- vulnerable at FAIL does not drop on `test_mcp_new`, `test_v6` or `test_fresh_cmdi`;
- patched-code FAIL drops;
- benign FAIL stays 0;
- wild FAIL rate is lower than v8.2's 9.5%.

### 4.3 Model C and the AST analyzer (Mustafa)

Proposed here from Model C's limitations. Mustafa owns the final wording and gates.

- **Code triage:** rebuild the code rows so provenance carries no label signal (paired or balanced rows), then
  re-measure. Release for code only if the code slice clears the same 0.85 confirm-precision gate.
- **Unseen injections:** widen the uncertain band, fitted out of fold, so a novel injection goes to a person
  instead of being rejected. Gate: no unseen injection rejected with score above 0.30; confirm precision ≥ 0.90.
- **AST:** taint across functions in Python, then a first JS/TS taint pass, so Model B findings in JS/TS servers
  can be corroborated. Gate: AST-alone recall on `test_mcp_new` above 8 of 81, with no more than 2 of 80 safe
  functions flagged.

### 4.4 The whole marketplace (Muhammad)

**Goal:** a lighter REVIEW load without letting more vulnerable releases through.

**Gate on run7** (same releases, same pipeline):
- vulnerable not approved ≥ 62 of 66;
- benign FAIL stays 0;
- benign REVIEW below 15 of 23.

Each analyzer change above is also re-run through the full pipeline:
- adversarial suite 32/32;
- demo set 17/17;
- contract conformance for every analyzer;
- browser E2E.

## 5. Comparators

| Comparator | Against | Why |
|---|---|---|
| previous release of the same model (v1.3, v8.2, C v1) | every change | the gate is relative to it |
| AST alone, Model B alone | the AST + Model B policy | shows what the combination adds |
| marker rule (`<IMPORTANT>`, override and concealment phrases) | Model A | shows what the model adds over a keyword rule |
| "always agree with the analyzer" | Model C | the rubber-stamping baseline (FYP-1: 0.337 confirm precision) |
| LLM judge, offline only | Model A, Model C | a reference point. The marketplace never calls an LLM during a scan |

## 6. Order of work

1. Build and freeze the new quiet-poison test set (two labellers). Score v1.3 on it to fix the numbers in §4.1.
2. Model B retrain with the fixed threshold rule (§4.2). Model C code-row rebuild (§4.3), in parallel.
3. Model A retrain with quiet data written by people. Server-level check (§4.1).
4. AST across functions (§4.3).
5. run7 and the full pipeline checks on the combined release (§4.4). Tag the FYP-2 release.

## 7. Risks

- **Small test sets.** Quiet poison written by people will be in the low hundreds. Mitigation: counts with
  intervals, two labellers, and no claims from fewer than 20 positives.
- **Writing training and test data in the same style.** Mitigation: different authors for the training and test
  quiet sets, and the 5-gram de-duplication between them.
- **REVIEW load versus recall.** Lowering REVIEW on benign servers can let vulnerable ones pass. The run7 gate
  holds both together.
