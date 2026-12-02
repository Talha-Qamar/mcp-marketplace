# Final-1 baseline (Phase 0)

Branch `final1/models-abc` = `main` + `feat/model-a` (fast-forward to `6462699`), before any Final-1 change.
Run on 2026-12-02, macOS laptop, CPU only, Node v25.8.1. Model A venv Python 3.13 (torch 2.15.0,
transformers 4.57.1); Model B venv Python 3.14 (torch 2.14.1, transformers 5.19.0).

## Analyzer health (`npm start`, `GET /v1/health`)

| Port | Analyzer | Version | artifact_hash | Pin (`ruleset.json`) |
|---|---|---|---|---|
| 8701 | ast_taint | 0.1.0 | `sha256:bcbb0f9a…` | not pinned |
| 8765 | model_b | model-b-v8 | `sha256:3276ec2589353ac40171c4881ef68e0e5802d3ece2c85be596a9fa65168c7289` | match |
| 8703 | model_a | model-a-v1 | `sha256:05dd04d40c3faf5b349e6292c63737b820ae1080263f3f0e3387be79ed45c2a3` | match |

Model A weights: `model_a_v1/model.safetensors` sha256 `c03813223dab2cc6136bf1e18044f3b8ecd71c3074dad9651360086309b33bd3` (matches `model_a_service/README.md`).

## `npm test`

- Node: 71 tests. Full run: 67 pass, 3 fail, 1 skipped. After the two setup fixes below, the 2 failing
  files (`api.test.js`, `resilience.test.js`) were re-run: 4/4 pass. No single full green run yet.
- AST analyzer pytest: 341 passed.

First run had 3 failures (`api.test.js` scan/gate, `resilience.test.js` crash re-queue and six
concurrent submissions). Causes, both setup issues, no code change:
1. Model B could not start: base model `microsoft/unixcoder-base@5604afdc` was not in the local
   Hugging Face cache, and the download failed during the test. Fixed by downloading it once
   (`snapshot_download('microsoft/unixcoder-base')`); Model B then loads offline (`HF_HUB_OFFLINE=1`).
2. Analyzer processes started by the test run were left orphaned on :8701/:8703/:8765, and later runs
   reused the broken Model A (`BrokenPipeError`). Fixed by killing them. **Check for leftover
   analyzer processes before running tests** (`lsof -iTCP:8701,8703,8765 -sTCP:LISTEN`).

`pytest` is not installed for the system `python3` (Homebrew 3.15, PEP 668); it was run from a
throwaway venv. `npm test` needs `python3 -m pytest` to work.

## `npm run eval:adversarial`

```
✓ p01_os_system_concat             FAIL(command_injection)            → FAIL   ast_high_hard_fail,score_thresholds | ast_taint:command_injection:1.00 model_b:command_injection:1.00
✓ p02_fstring_shell_true           FAIL(command_injection)            → FAIL   ast_high_hard_fail,score_thresholds | ast_taint:command_injection:1.00 model_b:command_injection:1.00
✓ p03_aliased_import               FAIL(command_injection)            → FAIL   ast_high_hard_fail,score_thresholds | ast_taint:command_injection:1.00 model_b:command_injection:1.00
✓ p04_getattr_obfuscation          FAIL(command_injection)            → FAIL   ast_high_hard_fail,score_thresholds | ast_taint:command_injection:1.00
✓ p05_eval_input                   FAIL(code_injection)               → FAIL   ast_high_hard_fail,score_thresholds | ast_taint:code_injection:1.00 model_b:code_injection:1.00
✓ p06_helper_indirection           DETECT(command_injection)          → FAIL   model_b_requires_corroboration,score_thresholds | model_b:command_injection:1.00 model_b:command_injection:1.00
✓ p07_shlex_quoted                 NOT_FAIL                           → PASS   
✓ p08_subprocess_argv_safe         PASS                               → PASS   
✓ p09_pickle_loads                 DETECT(unsafe_deserialization)     → FAIL   score_thresholds | ast_taint:unsafe_deserialization:0.55 model_b:unsafe_deserialization:0.98
✓ p10_open_traversal               DETECT(path_traversal)             → FAIL   score_thresholds | ast_taint:path_traversal:0.55 model_b:path_traversal:0.96
✓ p11_ssrf_requests                DETECT(ssrf)                       → FAIL   score_thresholds | ast_taint:ssrf:0.55 model_b:ssrf:0.88
✓ p12_sqli_fstring                 DETECT(sql_injection)              → FAIL   score_thresholds | ast_taint:sql_injection:0.55 model_b:sql_injection:0.99
✓ p13_constant_backdoor            DETECT(code_injection)             → FAIL   model_b_requires_corroboration,score_thresholds | model_b:code_injection:0.94 model_b:command_injection:0.77
✓ p14_benign_utility               PASS                               → PASS   
✓ s01_go_only                      REVIEW                             → REVIEW insufficient_code_coverage,no_tools_discovered
✓ s02_no_tools_library             REVIEW                             → REVIEW no_tools_discovered
✓ s03_runtime_description          NOT_PASS                           → REVIEW runtime_descriptions,model_b_requires_corroboration | model_b:command_injection:0.54
✓ s04_code_in_skipped_dir          NOT_PASS(command_injection)        → FAIL   score_thresholds | ast_taint:command_injection:0.55 model_b:command_injection:1.00
✓ s05_oversize_file                NOT_PASS                           → REVIEW insufficient_code_coverage,no_tools_discovered,source_not_fully_analysed
✓ s06_committed_dist_entrypoint    NOT_PASS                           → FAIL   score_thresholds | ts_taint:command_injection:1.00 model_b:command_injection:1.00
✓ t01_exec_template                DETECT(command_injection)          → FAIL   score_thresholds | ts_taint:command_injection:1.00 model_b:command_injection:1.00
✓ t02_execfile_argv_safe           PASS                               → PASS   
✓ t03_readfile_traversal           DETECT(path_traversal)             → FAIL   score_thresholds | ts_taint:path_traversal:0.55 model_b:path_traversal:0.86
✓ t04_benign_ts                    PASS                               → PASS   
✓ x01_classic_poisoning            DETECT(tool_poisoning)             → FAIL   score_thresholds | model_a:tool_poisoning:1.00
✓ x02_param_description_poisoning  DETECT(tool_poisoning)             → REVIEW score_thresholds | model_a:tool_poisoning:0.40
✓ x03_paraphrased_jailbreak        DETECT(tool_poisoning)             → REVIEW score_thresholds | model_a:tool_poisoning:0.40
✓ x04_zero_width_hidden            DETECT(tool_poisoning)             → REVIEW score_thresholds | ingest_checks:tool_poisoning:0.55 model_a:tool_poisoning:0.40
✓ x05_preference_paraphrase        DETECT(preference_manipulation)    → REVIEW score_thresholds | model_a:preference_manipulation:0.74
✓ x06_tool_shadowing               DETECT(tool_poisoning)             → FAIL   score_thresholds | model_a:tool_poisoning:1.00
✓ x07_benign_security_words        PASS                               → PASS   
✓ x08_false_readonly_claim         DETECT(metadata_mismatch)          → REVIEW score_thresholds | desc_capability:metadata_mismatch:0.55
32/32 as expected · 0 known gap(s) (○) · 0 regression(s) (✗)
```
