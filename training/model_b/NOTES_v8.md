# Model B — status (10 Oct 2026)

## Done
- Kaggle CLI set up locally (venv `~/.venvs/mcp-secure`, token in `~/.kaggle/access_token`).
- Run 01 (`kaggle_runs/run01_dwin/`, Kaggle notebook `model-b-sweep` v1): windowed model D_win
  on real-MCP test rows: recall 22/24 (92%), precision 96% (1 false alarm), PR-AUC 0.975 at
  threshold 0.84. Passes the 85%/70% bar. Trained adapters + logs in `output/`.
  Remaining misses: ShellProcess.exec, open_deeplink. FP: describeGoPackage-fixed (6,235 tokens).
- Scope decision: Model B flags injection AND hidden malicious hardcoded commands (backdoors).
- Taint analyzer is owned by a teammate; Model B work only (keep a slot for its 16 features).
- 23 never-used MCP CWE-77/78 advisories found -> `fresh_test/new_mcp_advisories.json`.
  These are the locked FRESH TEST SET (never train on them; evaluate once at the end).

## In progress when the session stopped
- `fresh_test/`: a helper agent was resolving the 23 advisories into function-level cases
  (`fresh_test_cases.json`, `fresh_test_log.md`). Check whether those files are complete;
  if not, rerun that step.
- `corpus/build_corpus.py`: collecting ~250 real MCP server repos (excluding dataset and
  fresh-test repos) -> `corpus/functions.jsonl`. Check `corpus/build.log`; rerunning the
  script is safe (already-cloned repos are reused).

## Update (later on 10 Oct)
- Fresh test set done: `fresh_test/fresh_test_cases.json`, 21 functions (12 vulnerable, 9 safe)
  from 6 projects, all checked. mcp-kubernetes-server pair dropped (duplicate of an old test case).
- Function extractor (`tsextract/extract_functions.js`) now also captures `server.tool(...)`,
  `setRequestHandler(...)` and `execute: async () => {}` handlers. Old version kept as
  `extract_functions.v6.js`. Corpus collection restarted with it (`corpus/build.log`).
- The hand-written robustness/backdoor suite was NOT created; writing backdoor examples was
  stopped in this session. Source those from existing public research datasets instead.

## Next
1. Label corpus: functions with no process-execution call -> safe; functions with one ->
   hand review (vulnerable / safe / backdoor). Split by repo into train / val / wild-eval.
2. Backdoor data: synthetic twins (curl|sh, reverse shells, exfiltration vs. benign
   hardcoded commands) + an independent hand-written adversarial/obfuscation suite
   (getattr(os,'system'), __import__, aliased imports, cp['ex'+'ec'], base64 payloads).
3. Rebalance training (~1:1 per epoch via sampling); keep eval sets at realistic ratios.
4. Repo-grouped cross-validation sweep on Kaggle: LoRA r 16/32/64, all-linear targets,
   full fine-tune, alternative backbone (UniXcoder); windows on.
5. Calibrate scores to the marketplace policy thresholds (review 0.40 / fail 0.75).
6. Package: scan(code)/scan_file/scan_repo -> score, verdict, evidence lines; model hash for
   `modelVersionHashes`; deterministic CPU inference; latency check; model card.
7. Final: evaluate once on fresh test + in-the-wild false-alarm rate.

## Update (evening, 10 Oct)
- Corpus collection running in background with batched extraction + per-repo cache
  (`corpus/per_repo/`, log `corpus/build.log`). Rerun `python3 -u build_corpus.py` to resume.
- General (non-MCP) npm/PyPI CWE-77/78 advisories: 320 with fix commits ->
  `general_cve/general_commit_targets.json`; extraction running in background
  (`general_cve/extract_general.py`, output `general_pairs.jsonl`, resumable).
- Automatic pre-labelling script was stopped by a safety check mid-write and removed.
  Labelling must go through review, or use the teammate's taint analyzer for triage.

## Update (night, 10 Oct)
- Both background jobs had crashed: the Mac's disk was full (175 MB free).
- Deleted the downloaded clones (functions were already cached), freeing ~4 GB. Both scripts now
  delete each clone right after processing. Corpus resumed at 73/250 cached repos; general CVE
  extraction resumed (34 advisories logged, ~27 pairs). Keep >= 3 GB free on the disk.

## Update (data collection finished, 10 Oct)
- Corpus done: 246 MCP repos, 697,278 unique functions (7,682 with a process-execution call)
  -> `corpus/functions.jsonl` (1 GB). Per-repo cache compressed to `corpus/per_repo.tar.gz`.
- General CVE extraction done: 285 before/after pairs from 135 advisories (npm 263, pip 22);
  15 advisories could not be fetched. -> `general_cve/general_pairs.jsonl`.
- Fixes: corpus skips repos whose clone exceeds 5 min; extract_general kills hung git fetches
  (process group) and skips advisories already in extract_log.jsonl on resume.
- `general_cve/repos/` (126 MB leftovers) can be deleted by hand.

## Scope change (10 Oct, agreed with user)
Model B becomes multi-label over code-level vulnerability classes:
command injection (CWE-77/78), path traversal (CWE-22), SSRF (CWE-918), code injection (CWE-94/95),
plus SQL injection (CWE-89) and unsafe deserialization (CWE-502) if data quality holds, plus backdoors.
Out of scope: description-level threats (tool poisoning, prompt manipulation); hardcoded secrets and
missing auth -> rule-based checks. Marketplace still gets one score (max over classes); evidence
lines carry the class.

- `general_cve/advisories/`: reviewed npm/PyPI advisories per CWE (gh api, saved raw).
- `general_cve/build_targets_multi.py` -> `multi_commit_targets.json`: 1,686 fix commits /
  1,357 advisories (path 666, codei 370, ssrf 360, sqli 168, deser 143; pip 879, npm 807).
  Only ~35 MCP-related advisories link a commit directly; recover the rest from version tags later.
- `general_cve/extract_multi.py` (running, log `extract_multi.log`, output `multi_pairs.jsonl`):
  blob-less partial fetch (low disk), 4 workers, keeps a pair only if the fix's changed lines touch an
  API relevant to the class. Afterwards it re-runs the command-injection targets with the same filter.

## Paused (10 Oct, user request) — where to resume
- Still running in background (both resumable; rerun the same command if stopped):
  `general_cve/extract_multi.py` (then `--cmdi`), log `extract_multi.log`; ~300/1686 at pause.
  `general_cve/resolve_mcp_tags.py`, log `resolve_mcp_tags.log`.
- New: `dataset_v8/build_v8.py` + `textprep.py` -> `dataset_v8/data/` (train_pool with repo folds,
  test_fresh_cmdi, test_v6, test_mcp_new, review_queue, synthetic_train, wild_eval, stats.json).
  Test-run on partial data worked (3m50s). Rerun after extraction finishes.
- Next: hand-review review_queue (tag-based MCP test pairs) -> multi-label training script
  (one score per class, max -> marketplace score) -> Kaggle CV sweep.

## Update (late 10 Oct) — v8 dataset built, training next
- Extraction finished: 3,156 advisory pairs (path 1087, ssrf 631, codei 531, sqli 346, cmdi 323,
  deser 246); 28 permanent fetch failures (deleted repos / rewritten commits). Capped at 5 most
  focused pairs per advisory (big fix commits mix in refactors).
- MCP test set for new classes hand-reviewed: tag pairs (`general_cve/mcp_tag_reviewed.jsonl`, 47 kept
  of 263) + commit pairs (`general_cve/mcp_commit_review.json`, 51 keep / 4 relabel to cmdi / 18 drop).
- `dataset_v8/data/` (232 MB): train_pool 28,057 rows (1,724 vuln: cmdi 362, path 583, ssrf 307,
  codei 194, sqli 146, deser 137; 680 repos; 5 repo-grouped folds balanced per class),
  test_mcp_new 194 (98 vuln, 27 MCP repos), test_fresh_cmdi 21, test_v6 46, synthetic 1,280,
  wild_eval 23,010 (46 held-out MCP repos, unlabelled).
- Kaggle: dataset `muhammadtalhaqamar/model-b-v8-data`; kernel `model-b-v8` (`kaggle_v8/train_v8.py`).
  STAGE="sweep" (7 configs on fold 0), then STAGE="final" with FINAL_CONFIG = sweep winner.
- Marketplace pushed to private repo https://github.com/Talha-Qamar/mcp-marketplace (no DB, no
  signing key, no node_modules; see its README).

## Update 2026-10-11: Model B v8 trained (stage 1 sweep + stage 2 final)
- Sweep (Kaggle v4, fold 0): winner unix_r32 (UniXcoder + LoRA r32), macro PR-AUC 0.586 vs 0.565 next best.
- Final (Kaggle v5): 5-fold CV macro PR-AUC 0.552 ± 0.043; thresholds (raw) review 0.31 / fail 0.65.
  Out-of-fold recall at fail 0.25, precision 0.70, ordinary-code flag rate 0.4%, top class correct 96%.
- Held-back tests at fail threshold:
  - test_v6 (cmdi): 22/24 caught, 0/22 false alarms.
  - test_fresh_cmdi: 11/12 caught, 2/9 false alarms.
  - test_mcp_new (new classes): only 6/98 caught at 0.65. Ranking is good for sqli (29/30 vulnerable twins
    score above their fix), partial for path (14/30) and ssrf (10/26).
  - Cause: one global threshold, tuned on out-of-fold data dominated by cmdi (cmdi scores about 0.98,
    other classes 0.3–0.6).
- Wild (23k ordinary MCP functions): flagged 2.3% at fail, 29.5% at review (review threshold too low).
  Top flags are real shell calls with fixed arguments (gemini-cli scripts); taint features should cut these.
- Files: kaggle_v8/results/ (model_b_v8/ adapter, final_report.json, test_predictions.json, sweep_results.json).
- Next: per-class thresholds from saved out-of-fold scores (needs one rerun of stage 2, about 4.5 h);
  more or cleaner path/ssrf training data.

## Update 2026-10-11 17:45: v8.1 (Model B = end-to-end scanner) training on Kaggle (v7)
- Taint / input tracing is the AST analyzer's job and is not a Model B input. Training now adds real corpus
  functions that use risky APIs with literal-only arguments as safe examples (dataset_v8/literal_sinks.py):
  6,719 found, 2,019 in train_pool.
- train_v8.py: per-class thresholds tuned on out-of-fold scores, calibrated to the marketplace scale
  (review 0.40 / fail 0.75), literal false-alarm limits, repo-level wild flag rate; Kaggle v7 running.
- Packaging done: model_b_service/ (model_b.py, serve.py, parity_check.py, release.py, README); marketplace
  engine.js runScan() uses MODEL_B_URL (fail-closed to REVIEW).
- When v7 finishes:
  1. Download the outputs.
  2. `python model_b_service/release.py <out>`.
  3. Retest the marketplace demos.
  4. Write MODEL_CARD.md.
  5. Copy model_b_service into mcp-marketplace and push (user approved).
- 18:10: model_b_service moved into the marketplace repo (mcp-marketplace/model_b_service; single copy).
  Release: `cd mcp-marketplace/model_b_service && python release.py <kaggle-out>`; then commit + push.

## Update 2026-10-12 04:40: v8.2 trained (Kaggle v8): NOT released, decision needed
- Run complete (about 2h50m on T4; GPU released). Outputs: kaggle_v8/results_v82/.
- CV (3 repo-grouped folds, reviewed labels): macro PR-AUC 0.77 ± 0.01 (v8.1: 0.57 ± 0.03).
  Not directly comparable, because the labels were cleaned.
- Same test functions, v8.1 → v8.2:
  - fresh_cmdi: precision 0.85 → 1.00, recall 0.92 → 0.92.
  - test_v6: recall 0.96 → 1.00.
  - test_mcp_new at fail: precision 0.90 → 0.85, recall 0.35 → 0.51.
  - test_mcp_new at review: precision 0.86 → 0.71, recall 0.62 → 0.77.
  - test_mcp_new ranking is about equal: any-vuln AP 0.81 → 0.82; vuln scored above its fix 67/80 → 68/80.
  - test_mcp_new per-class PR-AUC: ssrf 0.45 → 0.54, path 0.59 → 0.54, codei 0.75 → 0.65 (5 positives).
- Regression in path:
  - Wild functions flagged path at fail: 1.75% → 6.26%.
  - All wild functions at fail: 4.5% → 9.3%.
  - A sample of the newly flagged ones is internal file handling with no attacker input (false alarms).
  - Raising the path fail threshold to 0.93 brings wild back to 4.3%, but path recall on MCP test drops to 0/25.
- Blocker for both models: the marketplace FAILs a server if ANY function scores at or above 0.75.
  That fails 39/46 (v8.1) and 41/46 (v8.2) of the wild servers. Needs a server-level policy, for example:
  - Model B alone → REVIEW;
  - FAIL only if Model B fail is confirmed by the AST taint analyzer, or if at least k functions fail.

## Update 2026-10-12 11:30: v8.2 released and combined with the AST analyzer (PR #2)
- Release: v8.2 installed in mcp-marketplace/model_b_service.
  - Parity check: worst difference 0.0001 over 227 test functions.
  - Hash 3276ec25… recorded in ruleset.json.
- Merged the teammate's feat/ast-taint-analyzer. ruleset policy-v3 adds `modelBPolicy`:
  - Model B can FAIL a server only when the AST analyzer reports a medium/high flow of the matching
    category in the same function;
  - otherwise a fail-level score counts as 0.55 (REVIEW) and a review-level one as 0.25 (evidence).
- Tests:
  - all 6 demo scans give the expected verdict;
  - with the service down, scans go to REVIEW;
  - the HTTP API and the SSE stream work;
  - the AST fixtures pass 36/36.
- Branch feat/model-b-v8: https://github.com/Talha-Qamar/mcp-marketplace/pull/2 (not merged to main).
- Docs: model_b_service/MODEL_CARD.md.
