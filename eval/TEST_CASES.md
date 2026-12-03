# Test cases

Owner: Muhammad (structure, integration and end-to-end rows). Model owners add their own sections.
Run date for the Model C rows below: **2026-12-03**, 130 tests, all passing.

```bash
cd model_c_service && python -m unittest discover -s tests     # 130 tests
node scripts/conformance.js --url http://127.0.0.1:8704        # contract conformance
```

---

## Model C — verification model (owner: Mustafa)

### C1. Independence: the model is never told what the analyzer thought

This is the group that the whole independence claim rests on. If these pass by accident, the claim
in `RESULTS_model_c_v1.md` stops being true, so they assert absence as well as presence.

| id | input | expected | actual | pass |
|---|---|---|---|---|
| C1.1 | finding with `score: 0.9137` | `"0.91"` and `"0.9137"` absent from the model input | absent | ✅ |
| C1.2 | finding with `severity: "high"` | `"high"` absent from the input | absent | ✅ |
| C1.3 | finding with `slot: "model_b"` | analyzer id absent from the input | absent | ✅ |
| C1.4 | finding whose summary says "model score 0.91" | summary absent (it restates the score in words) | absent | ✅ |
| C1.5 | finding id `sha256:aaa…` | finding id absent from the input | absent | ✅ |
| C1.6 | two findings differing **only** in score/severity/slot | byte-identical input text | identical | ✅ |
| C1.7 | `include_score=True` (the reported ablation) | input format **changes**, so an ablation model can never be served against production inputs unnoticed | `[SCORE] 0.91` present, text differs | ✅ |

### C2. Label leak: comments stripped before the model sees code

Fix commits annotate their own fix, so a comment is a label in disguise.

| id | input | expected | actual | pass |
|---|---|---|---|---|
| C2.1 | `# SECURITY FIX: quote the argument` in the handler | not in the model input | absent | ✅ |
| C2.2 | `url = "https://x/#frag"  # drop me` | `#frag` kept, comment removed | correct | ✅ |
| C2.3 | `const v = '/* not a comment */'` | string contents survive | survive | ✅ |
| C2.4 | `` `select // from ${table /* evil */}` `` | template text kept, interpolation stripped | correct | ✅ |
| C2.5 | `const re = /a\/\/b/g; // gone` | regex literal kept, comment removed | correct | ✅ |
| C2.6 | `const r = total / count; // gone` | division not mistaken for a regex | correct | ✅ |
| C2.7 | unterminated `/*` block | fall back to original text, never mangle | fallback | ✅ |
| C2.8 | file that is nothing but comments | fall back rather than vanish | fallback | ✅ |

### C3. Decision rule (precedence `reject > uncertain > approve`)

| id | input | expected | actual | pass |
|---|---|---|---|---|
| C3.1 | one confirmed finding, severity medium | `reject` | reject | ✅ |
| C3.2 | one confirmed finding, severity **low** | `uncertain` (bar is ≥ medium) | uncertain | ✅ |
| C3.3 | all findings rejected, no coverage gap | `approve` | approve | ✅ |
| C3.4 | all rejected **+** a REVIEW reason with no finding ids | `uncertain` — the gap rules out approve | uncertain | ✅ |
| C3.5 | **confirmed severity high + coverage gap** | `reject` — a gap rules out approve but does not soften a confirmed finding | reject, and the rationale lists the coverage reason | ✅ |
| C3.6 | one uncertain among rejects | `uncertain` | uncertain | ✅ |
| C3.7 | no findings at all, no gap | `uncertain`, never `approve` on an empty basis | uncertain | ✅ |
| C3.8 | severity missing from the finding | treated as lowest → not a reject | uncertain | ✅ |

C3.5 is the case Talha asked to be pinned (`handoff/MODEL_C_BRIEF.md`, answer 4). It is tested both
as a unit and end to end through the service with a forced confirm.

### C4. Advisory only — never changes a verdict (spec D2, FR-5.8)

| id | input | expected | actual | pass |
|---|---|---|---|---|
| C4.1 | six valid REVIEW context shapes | `findings: []` in every one | `[]` in all six | ✅ |
| C4.2 | five malformed contexts (`reasons: None`, `[{}]`, `findings: None`, missing keys) | a contract status, never a crash, `findings: []` | ok/partial/not_applicable | ✅ |
| C4.3 | empty context | `not_applicable`, no recommendation | not_applicable | ✅ |
| C4.4 | same bundle + context twice | byte-identical result | identical | ✅ |

### C5. Coverage gaps name the place, not just the category

| id | input | expected | actual | pass |
|---|---|---|---|---|
| C5.1 | `insufficient_coverage` reason, message "only 3 of 40 files analysed" | message quoted in the rationale | quoted | ✅ |
| C5.2 | `coverage.skipped_code: [{path: src/big.py, reason: too large}]` | file named | `check by hand: src/big.py was not analysed (too large)` | ✅ |
| C5.3 | `coverage.unresolved_descriptions: ["t1"]` | tool **name**, not its id | `tool 'run_cmd' builds its description at runtime` | ✅ |
| C5.4 | a reason that *did* cite findings | not listed as a manual check (it was scored) | not listed | ✅ |
| C5.5 | manual checks present vs absent | decision unchanged — presentation only | unchanged | ✅ |

### C6. Windowing and config

| id | input | expected | actual | pass |
|---|---|---|---|---|
| C6.1 | default config | `max_len 1024, stride 768, max_windows 4` | matches the brief | ✅ |
| C6.2 | 1000-token sequence | windows at 0 and 384… → overlap = `max_len − stride` | correct | ✅ |
| C6.3 | long sequence | last window anchored to the **end**, so a trailing payload is scored whole | anchored | ✅ |
| C6.4 | 10,000 tokens | capped at 4 windows, truncation reported | capped + reported | ✅ |
| C6.5 | `stride > max_len` | rejected by config validation | rejected | ✅ |
| C6.6 | `t_c ≤ t_r` | rejected | rejected | ✅ |
| C6.7 | unknown config key | rejected | rejected | ✅ |
| C6.8 | threat not in `contracts/threats.json` | rejected | rejected | ✅ |

### Bugs found and fixed

| # | bug | how it surfaced | fix |
|---|---|---|---|
| 1 | `test_stride_larger_than_max_len_rejected` used a literal `stride=600`. Valid against `max_len 512`, but when the window moved to 1024 the case became legal and the test passed for the wrong reason. | changing the default window to 1024/768 | restated relative to `max_len`; added C6.1 pinning the default to the brief |
| 2 | Test helper `fid(n)` built ids as `str(n)*64`, which is not injective — `fid(1)` and `fid(11)` are both 64 ones. The rule deduplicates ids, so the cap fixture silently shrank from 205 to 195 rows. | the `MAX_FINDINGS` cap test failing by exactly the collision count | `format(n, "064x")`, with a comment saying why injectivity matters |
| 3 | Conformance's triage block hardcoded the `shell-runner` bundle, which ingests **0 tools** on this machine, so the triage evidence was empty and the checks were weaker than they looked. | manually inspecting a recommendation and finding `tool: server` | pick the first golden bundle that has tools; fall back to `golden[0]` |
| 4 | Coverage-gap rationales said a gap existed but not where, leaving the reviewer to find it. | reading `MUSTAFA_FINAL1_HANDOFF.md`, which asks for the file/tool to be named | `build_manual_checks()` + C5 |

### Known gaps in this suite

- Everything above runs against a **stand-in scorer**. The decision rule, the contract and the text
  preparation are fully covered; model quality is not, and cannot be until Phase 3b trains it.
- No parity test yet — `parity_check.py` needs a trained model and the Kaggle `test_predictions.json`.
- The "verdict identical with Model C on and off" regression over every demo and adversarial case is
  Phase 4 (`test/pipeline.test.js`, Muhammad). C4 proves the service cannot influence a verdict;
  Phase 4 proves the pipeline doesn't let it.

### Environment note

`npm test` currently has **7 failures on Windows** that are unrelated to Model C — 6 in
ingest/tool-discovery, 1 in the AST service (`python3` is not on PATH). Tool discovery returns 0
tools for `weather-tools` and `shell-runner`; only `db-helper` works. This is what hid bug 3. Needs
checking on macOS before it is treated as a real defect.

### C7. Overlap check — the independence proof (`training/model_c/overlap.py`)

```bash
cd training/model_c && python -m unittest discover -s tests     # 33 tests
```

Each key is exercised **in isolation**: the check tries keys in cost order and stops at the first
hit, so a fixture that still carries its repo name is caught by key 1 and proves nothing about keys
3 and 4.

| id | input | expected | actual | pass |
|---|---|---|---|---|
| C7.1 | candidate repo `https://github.com/ACME/Widget.git` vs indexed `acme/widget` | key 1, repo | repo | ✅ |
| C7.2 | same 40-hex commit, unrelated code | key 2, commit | commit | ✅ |
| C7.3 | pure reformat (newlines + indentation) | key 3, content_hash | content_hash | ✅ |
| C7.4 | one identifier renamed in a long body | key 4, jaccard ≥ 0.80 | jaccard | ✅ |
| C7.5 | genuinely different function | no violation | none | ✅ |
| C7.6 | GHSA in the 741-advisory exclusion list | key, ghsa | ghsa | ✅ |
| C7.7 | repo in `exclusions.json` with no indexed row | still barred | repo | ✅ |
| C7.8 | Model A row shape (`group: "repo:owner/name"`, `text`) | group read as a repo | repo | ✅ |
| C7.9 | row with neither code nor text | skipped, not crashed | skipped | ✅ |
| C7.10 | same candidates twice | identical violations (no salted hashing anywhere) | identical | ✅ |
| C7.11 | two `ReferenceIndex` instances | identical MinHash permutations | identical | ✅ |

**Live corpus smoke test.** 20 rows taken straight out of `model-b-v8-data/test_v6`, plus a
reformat and a near-duplicate, plus 5 genuinely novel rows, checked against all 53,575 Model B rows:
**22 flagged, 5 novel rows passed, exit non-zero.** Index build 2m25s (786 repos, 1,030 commits,
53,575 content hashes, 848,878 LSH buckets).

### Bugs found and fixed (continued)

| # | bug | how it surfaced | fix |
|---|---|---|---|
| 5 | `normalise_repo` took the **last** two path segments, so a provenance URL `owner/name/blob/<sha>/src/x.ts` normalised to `src/x.ts` — the row would look like a repo nobody had seen and pass the check. Model B's rows carry an explicit `repo`, so the live run never hit it; Model C's own advisory-sourced harvest hits it on every row. | C7 unit test asserting a blob URL reduces to its repo | take the first two segments after the host |
| 6 | Two overlap fixtures were caught by key 1 before reaching the keys they were written to test, so the content-hash and Jaccard paths were unproven while appearing green. | writing per-key isolation tests after the 22/22 smoke test looked like success | every fixture now strips the keys cheaper than the one under test |

### Measured property: what key 4 actually catches

A word 5-gram Jaccard is far more sensitive on short text than it looks. The 7-line fixture yields
only **30 shingles**, so one identifier occurring four times sits in ~20 of them:

| edit | Jaccard |
|---|---|
| `currency` → `ccy` | 0.224 |
| `ledger` → `book` | 0.364 |
| two identifiers renamed | 0.091 |
| whitespace reformat only | 1.000 (already key 3) |

So at ≥ 0.80 key 4 catches **near-identical text, not renamed near-duplicates**, and its reach
depends on evidence length rather than edit size. This is not tuned away — 0.80 is the threshold the
brief fixes, and Model A's own build removed just 13 rows of 17,509 with it. It does mean keys 1–3
and the 792-repo exclusion carry the real weight, and `DATASET_REPORT.md` must say so rather than
implying key 4 is a semantic duplicate detector.
