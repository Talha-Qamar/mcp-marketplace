# Test cases

Owner: Muhammad (structure, integration and end-to-end rows). Model owners add their own sections.
Run date for the Model C rows below: **2026-12-04**, 430 tests, all passing.

```bash
cd model_c_service  && python -m unittest discover -s tests    # 130 tests, the service
cd training/model_c && python -m unittest discover -s tests    # 300 tests, data + training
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

---

### C8. Function boundaries (`training/model_c/funcextract.py`, 28 tests)

A code example is one function, so a fix commit has to become the enclosing function in the parent
and in the fix. A wrong boundary does not raise — it yields a plausible row holding half a function
— so these assert the exact first and last line, never just that something came back.

| id | input | expected | actual | pass |
|---|---|---|---|---|
| C8.1 | a sink inside a nested helper | the **innermost** function, not the handler around it | `inner_sink`, exact lines | ✅ |
| C8.2 | `@mcp.tool()` above a handler | decorator included — often the only evidence the handler is reachable | included | ✅ |
| C8.3 | a method in a class | the method alone, not the class | `class Tools` absent | ✅ |
| C8.4 | a line outside any function | `None`, never a nearest guess | `None` | ✅ |
| C8.5 | a Python syntax error | `None` rather than a partial parse | `None` | ✅ |
| C8.6 | `if (!cmd) {` wrapping the target line | the enclosing **function**, not the `if` block | `runCmd` | ✅ |
| C8.7 | JS method shorthand, arrow property, `function` declaration | all four functions found | 4/4 | ✅ |
| C8.8 | `const s = "}"` inside a function | the brace in the string does not end it | correct end line | ✅ |
| C8.9 | `/* } */`, `/[{}]/g`, `a / b` division | comment, regex and division all handled | correct | ✅ |
| C8.10 | unterminated string or block comment | refuse — a guess would move every later brace | `None` | ✅ |
| C8.11 | `.map(s => {` at the end of a chain | the arrow starts at **its own** parameter list | correct line | ✅ |
| C8.12 | the `.filter(` line above that arrow | belongs to the enclosing function | `build` | ✅ |

**Real-code sweep.** 24/24 files in `src/mcpsecure` parse; 167/170 in the eval corpus, and all three
refusals are correct (one deliberate syntax-error fixture, two empty files). 1,342 functions found.

### C9. MCP source reading (`training/model_c/mcptools.py`, 44 tests)

| id | input | expected | actual | pass |
|---|---|---|---|---|
| C9.1 | `@mcp.tool()` + Google-style docstring | name, description and per-parameter text | correct | ✅ |
| C9.2 | `@mcp.tool(name=…, description=…)` | decorator keywords beat the function name and docstring | correct | ✅ |
| C9.3 | a docstring `Returns:` section | not leaked into the parameter list | absent | ✅ |
| C9.4 | `types.Tool(name=…, description=…)` | the low-level API form is found too | found | ✅ |
| C9.5 | `server.tool("n", "d", …)` | positional description | correct | ✅ |
| C9.6 | `server.registerTool("n", { description })` | description inside the options object | correct | ✅ |
| C9.7 | `"Don't pass user text directly."` | an apostrophe inside a double-quoted string survives | survives | ✅ |
| C9.8 | `{ name, title, description, inputSchema }` | `title` between the keys does not break the match | correct | ✅ |
| C9.9 | `new McpServer({ name: "files" })` | **not** a tool — it has a name but no description of its own | not a tool | ✅ |
| C9.10 | a bare Zod shape as the third argument | all four parameter names, three descriptions | correct | ✅ |
| C9.11 | `z.enum(["exact","prefix"]).describe(…)` | the comma inside the value does not cut the search short | found | ✅ |
| C9.12 | `os.system`, `pickle.loads`, `requests.get`, `open`, `eval` | five sink categories | 5/5 | ✅ |
| C9.13 | `self.conn.cursor().execute(q)` | a method sink on an unresolvable receiver | `sql` | ✅ |
| C9.14 | `shlex.quote` present in the file | recorded as sanitized | recorded | ✅ |
| C9.15 | two threat classes in one function | two entries, one per threat | 2 | ✅ |

**Table sync (4 tests).** The Python sink table is *imported* from `ast_taint_analyzer`, so it cannot
drift. The JS/TS table is transcribed from `src/mcpsecure/analyzers/builtin/ts_taint.js`, so these
read that file and fail if it has moved on. Failing here is the intended outcome of someone else
improving their analyzer — a prompt to re-sync, not a bug in their change.

**Real-code check.** 12 tool declarations and 12 sink functions (8 command_injection, 2
sql_injection, 2 ssrf) from the 6 files of the demo servers.

### C10. The dataset builder's three gates (`build_c_dataset.py`, 22 + 15 tests)

The 15 end-to-end cases run the script as a subprocess, because a gate only protects the project if
it fires in `main()`.

| id | input | expected | actual | pass |
|---|---|---|---|---|
| C10.1 | `declared_sources.verified: false` | stop; **nothing written** | exit 1, no `fold0.jsonl` | ✅ |
| C10.2 | the same with `--allow-unverified-sources` | build, warn, and record the override in the manifest | `declared_sources_verified: false` | ✅ |
| C10.3 | one row from a repo Model B saw | stop, naming the key and the row | exit 1, `repo` | ✅ |
| C10.4 | one row reusing one of B's 741 advisories | stop | exit 1, `ghsa` | ✅ |
| C10.5 | a threat class in only one repository | stop — it cannot reach 3 folds | "missing from fold" | ✅ |
| C10.6 | no raw files at all | a clear message, not a traceback | message, no traceback | ✅ |
| C10.7 | a clean build | 3 folds + locked test + manifest | all written | ✅ |
| C10.8 | every output file | no repository appears in two of them | none | ✅ |
| C10.9 | the manifest | each sha256 and row count matches the file on disk | matches | ✅ |
| C10.10 | the training folds | balanced to exactly 1:1 | 1:1 | ✅ |
| C10.11 | two runs of the same input | byte-identical outputs | identical | ✅ |
| C10.12 | a class with 10 positives and 2 negatives in one fold | balanced **per class**, not overall | 2:2 | ✅ |
| C10.13 | the locked test | keeps its natural ratio, 9:1 | 9:1 | ✅ |
| C10.14 | a one-sided class in a fold | kept, and counted in the manifest | counted | ✅ |
| C10.15 | the same text labelled both ways by two sources | counted as a `label_conflict`, not silently kept | counted | ✅ |
| C10.16 | a clean/poisoned text pair | same group, same carrier, labels 0 and 1 | correct | ✅ |

### C11. Exclusion join keys (`harvest_text.py`, 39 tests)

These keys *are* the catalog exclusion. If one fails the build still runs, the four-key overlap
check still reports clean, and servers Model A trained on walk into Model C's benign set — because
the catalogs identify servers by keys the overlap check does not look at.

| id | input | expected | actual | pass |
|---|---|---|---|---|
| C11.1 | registry `ac.compare/…` vs catalog `compare.ac` | the reverse-DNS namespace matches the domain | matches | ✅ |
| C11.2 | `io.github.someone` vs `someone.github.io` | same, for a GitHub Pages publisher | matches | ✅ |
| C11.3 | `https://www.example.com:8443/x` | reduces to the host, with and without `www` | both | ✅ |
| C11.4 | `@scope/mcp-server-foo@1.2.3` | version stripped, scope kept | `@scope/mcp-server-foo` | ✅ |
| C11.5 | `npm:`/`pypi:` prefix, `==2.0.0` pin | stripped | stripped | ✅ |
| C11.6 | `ad.tide/mcp` vs a catalog server named "MCP" | **not** a hit — different servers sharing a word | not a hit | ✅ |
| C11.7 | a title of 3 characters | not an identity | not a hit | ✅ |
| C11.8 | `"Weather Tools"` (13 chars) | is an identity | hit | ✅ |
| C11.9 | a server clean on all four keys | passes | passes | ✅ |
| C11.10 | a server matching two keys | the structured key is reported, so the report can say which works | `package` | ✅ |
| C11.11 | every payload source | records how its licence was established | all 3 | ✅ |
| C11.12 | every payload source | is **not** one of Model A's five | none | ✅ |

### Bugs found and fixed (continued)

| # | bug | how it surfaced | fix |
|---|---|---|---|
| 7 | A class living in only three repositories lost one to the locked test and could then no longer appear in all three folds. | the fold-coverage test, written before the split was | the locked test may not take the last repositories of a rare class; training coverage wins, and classes consequently absent from the locked test are printed and recorded |
| 8 | `funcextract` anchored an arrow function on its statement boundary, so `return xs.filter(…).map(s => {` began at the `return` — and `extract_at` then returned that arrow for a line in the **enclosing** function. | sweeping the repo's own `src/mcpsecure` | arrows anchor on their own parameter list |
| 9 | `new McpServer({ name: "files" })` became a tool carrying the description of the tool declared below it; one tool's parameter descriptions were attached to another's; and each parameter took the *next* parameter's description. | the three JS extraction tests | every lookup is bounded to the declaration's own call or object literal, matched on an offset-preserving mask |
| 10 | `query_db` on the project's own `db-helper` demo reported zero parameters: the SDK's documented form passes the schema as a bare third argument behind no key, and the extractor only looked for `inputSchema:`. Parameter descriptions are where a payload usually hides, so that was most of the signal. | running the extractor over the real demo servers | fall back to the first object literal in the call |
| 11 | The JS sink table was missing 15 of the analyzer's 42 `fs` sink names, so those hard negatives were never produced. | the table-sync test reading `ts_taint.js` | transcription re-synced; the test now fails on any future drift |
| 12 | Matching the bare last segment of a registry name excluded 16,718 rows, 11,182 of them on names of ≤ 8 characters — `ad.tide/mcp` against a catalog server called "MCP". | measuring the exclusion instead of trusting it | the bare segment is no longer a key; free-text names need 12 normalised characters |
| 13 | `automatelab/mcp-servers-tool-catalog` contributed **zero** publisher domains because it records none — the exclusion looked applied and excluded nothing. Its key is the npm/PyPI package. | the same measurement | per-field contribution counts are written to the output, and a field matching no row is called out |
| 14 | Running the harvest before `gh auth login` cached every refused request as `null`, so an authenticated re-run would have read those back and reported an **empty harvest with no error**. | running the tools stage unauthenticated | auth is checked once before the first call; auth failures are never cached. Three tests pin that a 404, a 410 and a 403 rate-limit message are *not* read as missing credentials |

### C12. Training metrics and calibration (`training/model_c/kaggle/train_c.py`, 42 tests)

Every number in `RESULTS_model_c_v1.md` comes out of these functions, and the brief's gate is read
off one of them. A wrong metric is invisible — it produces a plausible figure with nothing to check
it against. All 42 run without a GPU: `train_c.py` keeps torch inside the functions that use it.

| id | input | expected | actual | pass |
|---|---|---|---|---|
| C12.1 | `[1,0,1,0]` at descending scores | average precision = 5/6, computed by hand | 0.8333 | ✅ |
| C12.2 | 5 positives of 20, all ranked last | PR-AUC near the 0.25 base rate, not above it | < 0.30 | ✅ |
| C12.3 | a constant score for every row | ROC-AUC 0.5 — ties must average their ranks, or a constant model scores 1.0 | 0.5 | ✅ |
| C12.4 | 20 negatives, a 5% budget | exactly one false positive may be spent | respected | ✅ |
| C12.5 | 50 rows at p=1.0 that are all wrong | ECE near 1.0 | > 0.9 | ✅ |
| C12.6 | rows at exactly p=0.0 | counted, not dropped from the bins | counted | ✅ |
| C12.7 | overconfident logits (8.0, 80% correct) | temperature > 1, NLL improves | 1.0 < T, NLL ↓ | ✅ |
| C12.8 | underconfident logits | temperature < 1 | T < 1 | ✅ |
| C12.9 | any temperature | PR-AUC unchanged — calibration must not reorder anything | identical to 9 dp | ✅ |
| C12.10 | `probs_from` vs `sigmoid(logit/T)` | identical to 12 dp, or parity fails at 1e-3 | identical | ✅ |
| C12.11 | logit ±1e9 | no overflow | 1.0 / 0.0 | ✅ |
| C12.12 | a separable set | `t_c` is the **lowest** threshold meeting 0.90, not any of them | lowest | ✅ |
| C12.13 | a model with no signal at all | `None`, so the gate fails visibly — never a quiet 0.5 | `None` | ✅ |
| C12.14 | 3 rows at p=0.99, 100% precision | **rejected** — 3 rows is not evidence of 0.90 precision | `None` | ✅ |
| C12.15 | p exactly on `t_c` / `t_r` | decides, does not fall into uncertain | confirm / reject | ✅ |
| C12.16 | nothing confirmed | `confirm_precision: None`, not 0.0 (which reads as a failing model) | `None` | ✅ |
| C12.17 | a model that confirms everything | disagreement rate 0.0 — the rubber stamp is visible | 0.0 | ✅ |

**Release handover (5 tests).** These read `model_c_service/release.py` and `parity_check.py` and
assert the three interfaces between them and the training script. All three were wrong when first
written; see bugs 15–17.

### Bugs found and fixed (continued)

| # | bug | how it surfaced | fix |
|---|---|---|---|
| 15 | The bundle and finding shapes handed to `textprep.build_input` were **guessed, and wrong**: it reads `location.file` not `path`, treats `location.function` as a line *span* it slices with rather than a name, finds the tool via `location.tool_id`, and reads `input_schema` not `inputSchema`. Every one is a lookup that silently returns nothing — so rows came out as `[THREAT] … [TOOL] server [EVIDENCE]` with **no evidence at all**, which trains perfectly well and teaches the model to answer from the threat name. | adding the leak check, which crashed on a dict where it expected a string, then reading the formatter's actual signatures | `as_bundle()` written against the signatures, one implementation shared by the builder and the training script, with a comment naming each field |
| 16 | `release.py` reads predictions **keyed by split** and pulls each id's `text` out of the dataset. `train_c.py` wrote a flat list and the dataset had no `text` field, so the parity fixture would have come out empty or stopped on a missing key — hours after a GPU run finished. | reading `release.py` instead of assuming the formats lined up | predictions keyed by split; the builder writes `text` into every row |
| 17 | `train_c.py` wrote its own `parity/parity_cases.json` in a format nothing reads, while `parity_check.py` expects JSONL at `parity/<version>.jsonl` built by `release.py`. Two fixture formats, one of them dead. | the same read | the training script writes only `run_env.json`; `release.py` remains the single place a fixture is built |
| 18 | `build_input` returns a dict including a `notes` list — the formatter reporting it could not do its job — and that was being ignored. A row whose evidence did not survive would have trained as headers only. | the dict/string crash in bug 15 | rows with a "no evidence" note are dropped and counted; a fourth gate stops the build if an analyzer hint reaches the input header |

### C13. The negative mix (`build_c_dataset.py`, 9 tests)

Written after reproducing a bug that produced no error at all. These assert on the shape the real
data actually has: advisory rows paired, hard negatives unpaired.

| id | input | expected | actual | pass |
|---|---|---|---|---|
| C13.1 | 40 advisory pairs + 200 unpaired hard negatives | hard negatives **present** | 20 kept | ✅ |
| C13.2 | the same | 1:1, with half the negative budget reserved for hard negatives | 40 pos / 20 post-fix + 20 benign | ✅ |
| C13.3 | 40 pairs + only 10 hard negatives | pairs fill the gap; still 1:1 | 30 post-fix + 10 benign | ✅ |
| C13.4 | 30 unpaired positives + 100 hard negatives | hard negatives fill the gap; still 1:1 | 30 / 30 | ✅ |
| C13.5 | 40 pairs + no hard negatives | still 1:1 | 40 post-fix | ✅ |
| C13.6 | a class with only hard negatives | kept whole and flagged `one_sided` | 50 kept, flagged | ✅ |
| C13.7 | 10 positives + 2 negatives | the **smaller** side sets the size | 2 / 2 | ✅ |
| C13.8 | 12 pairs + 40 hard negatives | every kept paired negative has its own positive | holds | ✅ |
| C13.9 | the same input twice | identical selection | identical | ✅ |

### Bugs found and fixed (continued)

| # | bug | how it surfaced | fix |
|---|---|---|---|
| 19 | **Every hard negative would have been dropped.** Advisory rows arrive in pairs, so each of their positives already has a negative; hard negatives arrive unpaired. Trimming the two sides to equal length compared unpaired positives (none) against unpaired negatives (all the hard negatives) and kept the smaller — **zero**. 40 pairs + 200 hard negatives kept 40 pairs and none of the 200. Nothing raised: the build would have succeeded, every fold would have been balanced, and the most valuable source would just have been missing — leaving a set that teaches "fixed or not" and misses the 15-of-23 false-alarm problem Model C exists for. | running `balance()` on a stand-in of the real data shape before the harvest landed, rather than waiting to read the output | `HARD_NEGATIVE_SHARE = 0.5` reserves half of each class's negative budget for hard negatives before any post-fix row is used; whichever kind runs short, the other fills the gap |
| 20 | My own test had **blessed** bug 19: it asserted `balance_drop == 20` and that only paired rows survived, i.e. it encoded the broken behaviour as the expectation. | writing the reproduction above and finding the existing test agreed with the bug | test rewritten to assert the mix; the reproduction kept as its own class so the shape is documented |
| 21 | The first fix kept *all* positives and sized the negatives to match, so a class with scarce negatives came out lopsided — 40 positives against 8 negatives — defeating the point of balancing. | three pre-existing balance tests failing immediately | the smaller side sets the size; positives are drawn from the chosen pairs first so a paired negative always arrives with its own positive |
