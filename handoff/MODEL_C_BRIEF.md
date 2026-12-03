# Model C: brief for Mustafa's branch (`final1/model-c`)

Claude: this is your task. Read this file, then `handoff/FINAL1_PLAN.md` (the full team plan; you do
**Phase 3 only**), then the files listed under "Read first". Execute step by step, commit at the end of
every step, and stop to ask Mustafa at every ⛔.

## Who does what (so you stay in your lane)

| Person | Work | Branch |
|---|---|---|
| **Mustafa (you)** | Phase 3a–3d: Model C data, training, results/bias report, **and** the Model C service on :8704 | `final1/model-c` |
| Talha (lead) | Phase 1 (Model A), Phase 2 (Model B v8.3), final report + PR | `final1/models-abc` |
| Muhammad | After A, B and C are done: Phase 4 (launcher, policy rules, UI) and Phase 5 (end-to-end tests) | later, from the merged branch |

**Do not edit:** `model_a_service/`, `model_b_service/`, `training/model_a`, `training/model_b`,
`src/`, `public/`, `test/`, `config/`, `ruleset.json`. Those belong to Talha or Muhammad.
**You own:** `training/model_c/`, `model_c_service/`, and the `recommendation` part of
`contracts/analyzer-result.schema.json` together with `scripts/conformance.js`.

## Read first
`README.md`, `STATUS.md`, `spec/PIPELINE_SPEC.md` §5–7, `MID1_REPORT.md` §4 and §9–10,
`model_a_service/README.md` (your service mirrors it), `services/analyzer_kit/analyzer_kit.py`,
`contracts/analyzer-result.schema.json`, `src/mcpsecure/orchestrator/pipeline.js` (triage stage, ~line 70),
`training/model_a/build_dataset.py` (overlap-check logic to reuse).

## Setup
1. `git checkout final1/model-c` (already contains Phase 0: `training/`, `STATUS.md`, baseline).
2. `npm install && npm run seed`; Model B venv per `README.md`, then cache its base model once or it won't start:
   `cd model_b_service && .venv/bin/python -c "from huggingface_hub import snapshot_download; snapshot_download('microsoft/unixcoder-base')"`
3. Model A venv + weights per `model_a_service/README.md` (Python 3.13 works; `transformers==4.57.1`).
4. Kaggle CLI with **Mustafa's own** token (train on his account so Model C doesn't queue behind Model B).
   Talha shares: `muhammadtalhaqamar/model-a-v1-data`, `model-a-v11-data`, `model-b-v8-data`, `mcp-secure-eval-code`.
   Check with `kaggle datasets files muhammadtalhaqamar/model-b-v8-data`. ⛔ If access fails, ask Mustafa to ask Talha.
5. Gotchas from Phase 0: tests can leave analyzers running on :8701/:8703/:8765 (check `lsof -iTCP:8701,8703,8765 -sTCP:LISTEN` before tests);
   `npm test` needs `python3 -m pytest` to work.

## What already exists for Model C
The slot is wired but empty: `config/analyzers.json` has `model_c` (stage `triage`, `when: REVIEW`,
url empty), the pipeline calls it only on REVIEW with
`context = { verdict, reasons: [{rule, verdict, message, finding_ids}], findings: [{slot, ...finding}] }`,
the scan record stores `triage.recommendation` (`src/mcpsecure/engine.js` ~line 275), and the UI card
reads it (`public/js/mcpsecure.js` ~line 638). Muhammad will turn the slot on in Phase 4; you only need
the service to answer correctly on :8704.

## Response contract (fixed; build to this)
Extend `recommendation` in `contracts/analyzer-result.schema.json` with `per_finding[]`, and update
`scripts/conformance.js` in the same commit:

```json
{
  "analyzer": "model_c", "status": "ok", "coverage": { "...": "..." }, "findings": [],
  "recommendation": {
    "decision": "approve | reject | uncertain",
    "rationale": "deterministic template, one line per finding: id, decision, probability",
    "cited_finding_ids": ["..."],
    "per_finding": [
      { "finding_id": "...", "slot": "model_b", "threat": "command_injection",
        "decision": "confirm | reject | uncertain", "p": 0.93 }
    ]
  }
}
```

- "Findings that drove REVIEW" = `finding_ids` of `context.reasons` whose `verdict` is `REVIEW`.
- `reject` if any such finding is confirmed at severity ≥ medium; `approve` only if every such finding
  is rejected; REVIEWs with no finding ids (coverage, unavailable analyzer, runtime descriptions) → `uncertain`.
- Model C never sees the analyzer's score, id or severity in its **input** (it may use severity only in the decision rule above).

## Steps

1. **`model_c_service/textprep.py` + tests**: (finding, bundle) → input text, shared by training and serving.
   Code: `[THREAT] <class> [KIND] code [TOOL] <name>(params: …) [EVIDENCE] <handler, comments stripped>`,
   windows **1024 / stride 768, max 4** (ModernBERT; was 512/384, set to fit the CodeBERT fallback, which keeps
   512/384 if you switch to it). Text: `[THREAT] <class> [KIND] text [TOOL] <name> [EVIDENCE] <description + param descriptions>`.
   Also fix the `model_c_config.json` format: `{version, backbone, max_len, stride, max_windows, temperature, t_c, t_r, threats}`.
2. **Phase 3a data**: exactly as in the plan (sources, labels, overlap check that fails the build,
   no A-generator text, repo-grouped 3 folds, targets, locked test). Output `training/model_c/data/` + `DATASET_REPORT.md`.
   If time runs short, use the plan's fallback (advisory time-split code + transplanted text; PMA → `uncertain`).
3. **Phase 3b training** on Kaggle T4: `answerdotai/ModernBERT-base` (fallback `microsoft/codebert-base`),
   sweep on fold 0, 3-fold CV, final model, temperature scaling, `t_c` (confirm precision ≥ 0.90) and
   `t_r` (reject NPV ≥ 0.90). Save a `parity/` file of inputs + Kaggle scores. One ablation **with** the analyzer score.
4. **Phase 3c results**: `training/model_c/RESULTS_model_c_v1.md` with the metrics, baselines and bias checks listed in the plan.
   ⛔ If locked-test confirm precision < 0.85, stop and show Mustafa (he tells Talha).
5. **Phase 3d service** (`model_c_service/`, port 8704, mirror `model_a_service/`): `model_c.py`, `serve.py`
   (via analyzer_kit; health has `engine: "model"`, `artifact_hash`, `threats`), `parity_check.py` (≤ 1e-3),
   `release.py`, `tests/`, `README.md` (Weights section with the Kaggle command + sha256), `MODEL_CARD.md`,
   `requirements.txt`. Deterministic CPU inference. You can build it with a stub scorer while training runs.
   `node scripts/conformance.js --url http://127.0.0.1:8704` must pass.

## Sources Model A and Model B already use (do NOT use them for C's training data)
Model C must be independent of A and B, so its training data cannot come from their sources.

**Model A v1.2** (Hugging Face datasets, plus everything A v1/v1.1 used: MCPTox, MSB):
- `Lakera/gandalf_ignore_instructions`, `Lakera/mosscap_prompt_injection`
- `nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1`
- `fevziegeyurtsevenler/mcp-tool-poisoning`, `msaleme/mcp-tool-poisoning-fixtures`
- `automatelab/mcp-servers-tool-catalog`, `AgenticResourceDiscovery/verified-mcp-tools`. These are MCP tool
  catalogs: **drop every server that appears in them** from C's benign text harvest, not just the identical rows.

**Model B v8.3**: B's 246-repo corpus, its wild repos, every GHSA in any file of `model-b-v8-data` (741; this
replaces `multi_commit_targets.json`, see Answers below),
plus the 123 MCP hard negatives now in `model-b-v83-data` (`source == "mcp_hardneg"`). B does **not** use
CVEfixes or CrossVul, so those stay free for C as the plan says.

Your overlap check (repo, commit, hash, 5-gram) should run against A's `model-a-v12-data` and B's
`model-b-v83-data` Kaggle datasets as well as the older ones. ⛔ If either isn't visible yet, ask Talha.

Use public datasets only. Don't write training examples yourself or with an LLM (PMA is the one exception
the plan allows: a small hand-written set, reported separately).

## Handbook 2026 (read `handoff/HANDBOOK_ALIGNMENT.md`)
- AI-assisted, not AI-led: Mustafa makes and can defend every design decision. Claude drafts, Mustafa reviews
  each diff. Stop at every ⛔ (the four questions you sent were exactly right).
- Add Model C rows to `fyp/DISCLOSURE_FORM13.md` and your entries to `fyp/AI_USAGE_LOG.md` as you go.
- Write `fyp/ownership/mustafa.md` yourself (explain / justify an alternative / predict failures / modify).
- Model C tests go into `eval/TEST_CASES.md` (input, expected, actual, edge cases), including the
  confirmed-finding + coverage-gap case.

## Rules
- Never commit weights, `.venv`, `database/marketplace.db`, `database/mcs_key.json`.
- Locked test sets are scored once, after training; never for training, model choice or thresholds.
- Nothing from a candidate server is ever executed. Model C reads evidence only.
- Every number in a report comes from a file in the repo.
- Licences for every new dataset listed in `training/model_c/DATASET_REPORT.md` (Form 13).

## Done when
- `training/model_c/`: builder, passing overlap check, Kaggle training kernel, `DATASET_REPORT.md`,
  `RESULTS_model_c_v1.md`, `final_report.json`; weights on Kaggle with sha256 recorded
- `model_c_service/` serves on :8704, passes its tests, parity and conformance
- `STATUS.md` Model C row updated
- `final1/model-c` pushed; tell Talha so he can merge it into `final1/models-abc`

## Answers to Mustafa's questions (Talha, 2026-12-03)
1. **`run7gpu.jsonl`**: committed as `eval/results/run7gpu.jsonl.gz` (148 scans; `gunzip -k` it, and the
   `.jsonl` stays gitignored). Use only its REVIEW scans for C's locked test.
2. **`multi_commit_targets.json`** is lost. It listed 1,357 advisories that B *targeted*, but only the 741 GHSAs
   in `model-b-v8-data` made it into B's data. The rest never reached B, so B never saw their code. Your
   741-GHSA exclusion is the right list, as long as it is pulled from **all** files (train_pool, synthetic,
   test_*, wild_eval). Also exclude the repos of v8.3's `mcp_hardneg` rows (`model-b-v83-data`).
3. **Windows**: 512 was chosen for the CodeBERT fallback, not on purpose for ModernBERT. Use **1024 / stride 768 /
   max 4**. On B's functions (about 3.3 chars per token), 85.7% fit in one 512 window, 95.5% fit in one 1024
   window, and 1024×4 covers over 99%. 2048 adds little (98.8% in one window) and costs T4 memory.
   Record `max_len`/`stride` in `model_c_config.json` and use the same values in serving and in the parity file.
4. **Decision rule**: your reading is right. A confirmed finding at severity ≥ medium → `reject`, even if
   there is also an id-less REVIEW reason such as `insufficient_coverage`. A coverage gap only rules out
   `approve`. Order: reject > uncertain > approve. The rationale should also list the coverage reason. Add a
   test for this case.
