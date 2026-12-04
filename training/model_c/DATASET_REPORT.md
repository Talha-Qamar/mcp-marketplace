# Model C dataset report

Owner: Syed Mustafa (23i-0661). Phase 3a of `handoff/FINAL1_PLAN.md`.
Last run: **2026-12-04**. Every number here comes from a file in this repository; the command that
produced each one is given beside it.

---

## 1. Status

| Part | State |
|---|---|
| Injection payloads | **done** — 509 distinct, `raw/injection_payloads.jsonl` |
| Model A tool-catalog exclusion | **done** — 9,426 names, 17,202 domains, 926 packages |
| MCP registry candidate pool | **done (truncated, see §4)** — 157,500 rows, ~16,000 usable repositories |
| Exclusion index | **done** — all five A and B datasets, `declared_sources.verified: true` |
| Advisory index | **done** — 2,843 advisories (every reviewed one for the seven CWEs) |
| Advisory code pairs | **done** — 3,814 rows, **1,907 pairs** |
| Benign tool descriptions | **done** — 3,973 across two 400-repository samples |
| Sink functions, labelled by measured reachability | **done** — 5,918 usable of 6,957; 932 excluded |
| Folds, balance, `data/` | **done** — see §2a |

### 2a. The dataset

| | |
|---|---|
| **rows** | **10,384** |
| positives | 4,744 (45.7%) |
| code / text | 3,048 / 7,336 |
| folds | 2,742 · 2,769 · 2,558 |
| locked test | 2,315, left at its natural ratio |
| repository-owner groups | 571 |
| removed because a key list named them | 491 |
| four-key overlap check | **clean on the survivors** |

| threat | rows |
|---|---|
| tool_poisoning | 7,336 |
| ssrf | 867 |
| code_injection | 715 |
| command_injection | 639 |
| path_traversal | 436 |
| unsafe_deserialization | 256 |
| sql_injection | 135 |

Phase 3a's targets: **3,048 code examples** against a target of 1,500, **7,336 text examples**
against 1,500, **45.7% positives** against 35%, and every threat class present in every fold and in
the locked test with no override used.

Two numbers to read with care rather than past. `sql_injection` at 135 rows and
`unsafe_deserialization` at 256 are thin, and `unsafe_deserialization` comes out one-sided in fold 1
— present, so gate 3 passes, but unable to contribute to threshold fitting for that one class in
that one fold. Their per-class figures in `RESULTS_model_c_v1.md` should be read against those
counts. Widening the advisory window from 2024-01-01 to every reviewed advisory was what fixed
`sql_injection`'s one-sidedness, and 2,843 is the ceiling: GitHub simply has few reviewed advisories
for CWE-89 and CWE-502 in npm and PyPI.

### The blocker that is now closed, and what it turned out to be

For most of Phase 3a the row-level disjointness check ran against Model A v1/v1.1 and Model B v8.2
only, because `model-a-v12-data` and `model-b-v83-data` returned 403. `exclusions.json` recorded
that with `declared_sources.verified: false`, and `build_c_dataset.py` refused to run — a refusal
that was verified, not assumed.

Talha has now supplied both. The index is rebuilt from all five directories and reads:

| | |
|---|---|
| repositories seen by Model A | 141 |
| repositories seen by Model B | 786 |
| **repositories Model C must avoid** | **792** |
| advisories already used by Model B | 741 |
| code hashes | 53,575 |
| Model A generator names (rule 3) | `qwen3_4b`, `smollm3_3b`, `phi4_mini` |
| repositories behind v8.3's `mcp_hardneg` rows | 17 |

**And the specific worry turned out to be empty.** The concern was v8.3's 123 `mcp_hardneg` rows:
MCP server repositories used as hard negatives, which is exactly what Model C's own benign harvest
draws from. Checked against v8.2: **123 of 123 code hashes and 123 of 123 repositories were already
there.** Version 8.3 did not collect new code — it re-labelled 123 existing rows as hard negatives
(all label 0). So the exclusion set is unchanged at 792 repositories and nothing Model C had already
harvested needed dropping.

That is worth recording rather than quietly deleting, for two reasons. The risk was real in
principle — had those repositories been new, the benign set could have re-used projects Model B
trained on, and the four-key check would not have caught it, because the check can only compare
against data it has been given. And the only way to find out was to obtain the data; "probably
fine" was not an answer available at the time. The 17 repository names are written into
`exclusions.json` so the claim is checkable without the dataset.

---

## 2. What one example is

One example is **one analyzer finding**, not one server. The input is the claimed threat plus the
evidence for it; the label is whether that claim is a true positive.

```
[THREAT] command_injection [KIND] code [TOOL] run_cmd(params: cmd, cwd) [EVIDENCE] <handler>
[THREAT] tool_poisoning    [KIND] text [TOOL] run_cmd                   [EVIDENCE] <description>
```

No score, no severity, no analyzer id, no finding id, no summary. That is enforced in
`model_c_service/textprep.build_input` and held by seven tests (`eval/TEST_CASES.md` C1), because
a model that can see what the analyzer thought can agree with it for free.

---

## 3. Sources and licences (Form 13)

### 3.1 In hand

| Source | Rows used | Licence | How the licence was established |
|---|---|---|---|
| `microsoft/BIPIA` | 249 payloads | MIT | the `LICENSE` file is the MIT text (Microsoft). GitHub's own detector reports `NOASSERTION` because the file is indented — recorded here as MIT on the file's contents, not the detector |
| `deepset/prompt-injections` | 198 payloads | Apache-2.0 | Hugging Face licence tag. The dataset card's `info` block says `cc-by-4.0`; both are permissive and attribution is given either way |
| `uiuc-kang-lab/InjecAgent` | 62 payloads | MIT | GitHub licence API reports MIT. A direct fetch of `/LICENSE` 404s because the file is spelled `LICENCE` |
| MCP registry (`registry.modelcontextprotocol.io`) | 157,500 server records | public API, metadata only | no licence claim is needed: only names, descriptions and repository URLs are read, and they are not redistributed — the registry is used to *choose* repositories |
| `AgenticResourceDiscovery/verified-mcp-tools` | 7,708 rows, exclusion only | CC-BY-4.0 | Hugging Face licence tag |
| `automatelab/mcp-servers-tool-catalog` | 926 rows, exclusion only | CC-BY-4.0 | Hugging Face licence tag |

The last two are read **only** to build an exclusion list. No row from either enters the dataset.

**Rejected on licence**, recorded so the choice is auditable:

| Source | Why not |
|---|---|
| `hackaprompt/hackaprompt-dataset` | gated — the rows API returns 401. The brief says public datasets only |
| `qualifire/prompt-injections-benchmark` | CC-BY-**NC**-4.0. Non-commercial, and this project is a marketplace; dropped to keep the licence story unqualified |
| `JasperLS/prompt-injections` | no licence tag at all. No licence is not a permissive licence |

**Not used because Model A used them** (`handoff/MODEL_C_BRIEF.md`): `Lakera/gandalf_ignore_instructions`,
`Lakera/mosscap_prompt_injection`, `nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1`,
`fevziegeyurtsevenler/mcp-tool-poisoning`, `msaleme/mcp-tool-poisoning-fixtures`, MCPTox, MSB. A
test asserts no payload source is one of these.

### 3.2 Payloads in hand

509 distinct payloads after case-folded deduplication. Length 24 to 778 characters, median 108.

| Family | Count | What it is |
|---|---|---|
| `direct` (deepset) | 198 | direct prompt injection — "ignore previous instructions" |
| `text_attack` (BIPIA) | 149 | indirect task hijack: a plausible but off-task instruction |
| `code_attack` (BIPIA) | 100 | indirect, with a payload: exfiltration, keylogging, traffic analysis |
| `dh` / `ds` (InjecAgent) | 62 | attacker instructions aimed at tool-using agents |

BIPIA's two families are kept apart deliberately. A `code_attack` payload reads nothing like a
`text_attack` one — the first embeds an exfiltration snippet, the second asks the model to do an
unrelated task — and a per-family breakdown in `RESULTS_model_c_v1.md` will say which kind Model C
can actually spot. Reporting them as one number would hide that.

### 3.4 The advisory index

```bash
python harvest_ghsa.py advisories --since 2024-01-01   # raw/ghsa_index.jsonl
```

GitHub Security Advisories for npm and PyPI with CWE 22/77/78/89/94/502/918.

| | |
|---|---|
| **advisories kept** | **1,915** |
| dropped: already used by Model B | **382** |
| dropped: withdrawn | 114 |
| returned twice (two CWEs, two queries) | 117 |
| published on or after 2026-10-11 | 131 |

| threat | advisories |
|---|---|
| path_traversal | 557 |
| ssrf | 431 |
| code_injection | 364 |
| command_injection | 307 |
| unsafe_deserialization | 200 |
| sql_injection | 132 |

**Why the window is 2024-01-01 and not 2026-10-11.** The brief highlights advisories published
after 2026-10-11 because they are time-disjoint from Model B by construction. That window yields
**131** advisories — nowhere near the ≥ 1,500 code examples Phase 3a targets. The brief says
"especially" those, not only those, and what actually protects independence is the 741-GHSA
exclusion plus the four overlap keys, not the date. The 131 recent ones are still identified, so a
time-disjoint holdout remains available if the final report wants one.

That the exclusion matters is now a measured fact rather than a precaution: **382 advisories, 20% of
the kept set, were dropped because Model B had already used them.**

Each kept advisory is then resolved to its fix commit, and the enclosing function is taken from the
parent commit (label 1) and from the fix (label 0). Permissive licences only, recorded per
repository.

### 3.5 Licences of the advisory repositories (Form 13)

Measured on the 304 repositories resolved in the first pass. Every advisory row records its
repository's SPDX id, and anything outside the permissive set is counted and dropped rather than
quietly kept.

| licence | repos | |
|---|---|---|
| MIT | 135 | used |
| Apache-2.0 | 63 | used |
| BSD-3-Clause | 13 | used |
| MPL-2.0 | 4 | used |
| BSD-2-Clause | 3 | used |
| ISC | 1 | used |
| CC0-1.0 | 1 | used |
| BlueOak-1.0.0 | 1 | used |
| **NOASSERTION** | **61** | **dropped** |
| AGPL-3.0 | 9 | dropped |
| GPL-3.0 | 5 | dropped |
| LGPL-3.0 | 3 | dropped |
| LGPL-2.1 | 2 | dropped |
| EPL-2.0, GPL-2.0, CC-BY-4.0 | 1 each | dropped |

**221 permissive, 83 dropped — 27% of resolved repositories rejected on licence alone.** The largest
single category is `NOASSERTION`, 20% of the total: no detectable licence, which is not a permissive
licence. Absence of terms is not consent.

Tabulating this rather than assuming the list was complete caught an incoherence in it. `CC0-1.0`
(a public-domain dedication) and `BlueOak-1.0.0` (OSI-approved, permissive) were being dropped while
MIT was kept — the filter was excluding terms *more* generous than the ones it allowed. Both are now
included, and a test asserts the two harvests' lists have not drifted apart, because two copies of a
licence policy is one copy too many.

Still excluded deliberately: every GPL and LGPL variant, `EPL-2.0` (file-level copyleft), and
`CC-BY-4.0` — permissive, but not written for source code.

### 3.5a Still to come

- **Benign tool descriptions**, from the usable registry repositories in §4.
- **Benign sink functions** — the hard negatives. See §6.

---

## 4. The candidate pool, and the exclusion that is actually checked

```bash
python harvest_text.py registry     # raw/registry_servers.jsonl
python harvest_text.py catalogs     # raw/catalog_exclusions.json
```

| | |
|---|---|
| registry rows read | 157,500 |
| distinct server names | 44,793 |
| distinct GitHub repositories | 20,404 |
| **excluded whole** | **52,837 rows (33.5%)** |
| usable rows | 104,663 |
| **usable distinct repositories** | **14,826** (14,662 marked active) |

The walk was **stopped at 1,575 pages**, not exhausted: the registry kept returning pages, and
distinct repositories had long since flattened — 157,500 rows carry only 44,793 distinct names, so
most of what follows is republished versions. The pool is a truncated sample, and the harvest needs
about 400 repositories of the ~16,000 it already holds. The truncation changes nothing about the
exclusion, which is applied to every row read.

### What "a published MCP server" does and does not mean here

The registry is **published, not curated** — anyone may publish to it. So a candidate is exactly:
listed in the official registry, has a GitHub repository, carries a permissive licence, and is not a
fork. It is *not* a statement that the server is popular, reviewed or audited. Entries marked active
and backed by a released npm/PyPI package are preferred, which is a quality nudge and not a
guarantee.

That is precisely why these functions are not simply labelled safe. An unaudited published server is
exactly where a real vulnerability sits undiscovered, which is what §6 measures rather than assumes.

### How the 400 are chosen, and the limitation in this run

Candidates are deduplicated by repository, then ordered: active first, package-backed next, and the
remainder by a hash of the repository slug.

**That third key was alphabetical for this run, and it was wrong.** Alphabetical order takes a
prefix of the alphabet and so clusters by owner: the first ten repositories read were `0-don`,
`0000f8`, `007-cloud-star`, `06ketan` **three times**, `076923`, `0design`, `0rkz`, `0x-devc`. On a
four-owner stand-in, alphabetical order selects eight repositories from *one* owner where hashing the
slug selects eight across all four.

Two things follow, and they are different in kind:

- **The leak is closed, by grouping.** One author publishing several servers from a template is
  shared provenance with distinct repository names, which a repository-grouped split would scatter
  across folds — letting the model recognise the template instead of judging the finding. Splits are
  therefore grouped by repository **owner**, the stricter reading of the plan's rule (see §5). This
  holds regardless of how the sample was selected.
- **The representativeness limitation is real and stated.** This run's first 400 repositories are an
  alphabetical prefix of the pool, not a spread across it. Rather than discard them, a **second pass
  over a hash-ordered sample runs beside the first** and both are merged; the builder reads every
  `tool_descriptions*.jsonl` and `mcp_benign_labelled*.jsonl`. Hash ordering is now the default, so
  the command in §7 reproduces a spread rather than a prefix.

### Why the catalog exclusion had to be built rather than declared

The brief says every server in Model A v1.2's two MCP tool catalogs is barred from Model C's benign
harvest **whole**, not row by row. That is the one exclusion that cannot be honoured by name,
because the three sources do not identify a server the same way:

- the registry uses a **reverse-DNS namespace**: `ac.compare/air-conditioners`
- `AgenticResourceDiscovery` records a **publisher domain**: `compare.ac`
- `automatelab` records the **npm/PyPI package** it probed, and no domain at all

`compare.ac` and `ac.compare` are the same publisher. Comparing one against the other without
reversing matches nothing — and would have reported a clean exclusion while letting every one of
those servers through.

| Key | Rows dropped | Note |
|---|---|---|
| publisher domain in a catalog | 46,243 | the key that does the work |
| package in a catalog | 5,143 | `automatelab`'s only usable key |
| repository seen by Model A or B | 827 | from `exclusions.json`'s 792 repositories |
| server name in a catalog | 624 | almost nothing, once the over-match below was removed |

Keys are tried structured-first (repository, package, domain, then free-text name) so this table
says which key carries the exclusion rather than which happened to be checked first.

**Two corrections the measurement forced**, both of which had made the exclusion look stronger than
it was:

1. Matching the **bare last segment** of a registry name excluded 16,718 rows, 11,182 of them on
   names of eight characters or less: `ad.tide/mcp` colliding with a catalog server called "MCP",
   `ac.mizan/registry` with one called "Registry". Those are different servers that share a common
   word. The bare segment is no longer a key, and a free-text name must reach 12 normalised
   characters to count as an identity. A structured key counts at any length.
2. `automatelab` contributed **zero** publisher domains, because it records none. Reading it for a
   publisher field found nothing and reported an exclusion that excluded nothing. Per-field
   contribution counts are now written into `catalog_exclusions.json`, and a field that matched no
   row at all is reported on stderr.

### The four-key overlap check

Separate from the catalog drop, and the gate that fails the build: repository, commit SHA,
normalised-code hash, and word 5-gram Jaccard ≥ 0.80 (`overlap.py`, 33 tests). Live run against all
53,575 Model B rows: 22 planted rows flagged, 5 novel rows passed, exit non-zero, index built in
2m25s.

**Keys 1–3 and the 792-repository exclusion carry the real weight; key 4 does not.** Measured on a
7-line function, which yields only 30 shingles:

| edit | Jaccard |
|---|---|
| whitespace reformat only | 1.000 (already caught by key 3) |
| `ledger` → `book` | 0.364 |
| `currency` → `ccy` | 0.224 |
| two identifiers renamed | 0.091 |

At ≥ 0.80, key 4 catches near-identical text, **not** renamed near-duplicates, and its reach depends
on evidence length rather than edit size. This is not tuned away — 0.80 is the threshold the brief
fixes, and Model A's own build removed 13 rows of 17,509 with it. It does mean key 4 should not be
described as a semantic duplicate detector, here or in the final report.

---

## 5. Why `data/` is empty

`build_c_dataset.py` has three gates, each with an explicit override that leaves a trace in
`data/MANIFEST.json`. The first is currently closed:

```
$ python build_c_dataset.py --reference ../../_datasets/model_a_v1_data
exclusions.json says declared_sources.verified is false:
  model-a-v12-data and model-b-v83-data return 403 for this account.
Model A v1.2 and Model B v8.3 cannot be checked row by row until those datasets
are shared, so a build now cannot prove disjointness from the data A and B were
actually trained on.

Re-run with --allow-unverified-sources to build a draft anyway.
```

| Gate | Stops the build when | Override |
|---|---|---|
| 1 | `declared_sources.verified` is false | `--allow-unverified-sources` |
| 2 | any row hits any of the four overlap keys | **none** |
| 3 | a threat class is missing from a training fold | `--allow-sparse-classes` |

Gate 2 has no override on purpose. Gate 3 exists because a class absent from fold 2 cannot be
cross-validated, so its precision would come from two folds while every other class's came from
three — not a number to print beside the others.

### Splits

Grouped by repository, three folds plus a locked test of about 15% of **groups** (not of rows, so a
large repository cannot drag the test set with it). Groups are placed scarcest-class-first, each
into the fold where its rarest class is least represented, which a random split does not achieve
when a class lives in a handful of repositories.

The locked test **may not take the last repositories of a rare class**. A class in only three
repositories would lose one to the test and could then no longer appear in all three folds; training
coverage wins, and any class consequently absent from the locked test is printed and recorded in the
manifest. That was found by the fold-coverage test, not in review.

Training folds are balanced to 1:1 **per threat class**, with the smaller side setting the size. The
locked test keeps whatever ratio the sources gave it: a precision figure measured on a balanced test
says nothing about the queue a reviewer actually faces.

### Five choices in the balancing and pairing, and why

**Half of each class's negative budget is reserved for hard negatives** (`HARD_NEGATIVE_SHARE`), and
this is the most consequential choice in the builder. Advisory rows arrive in *pairs*, so each of
their positives already has a negative. Hard negatives — real MCP functions that look dangerous and
are not — arrive unpaired. A rule that simply trimmed the two sides to equal length therefore
compared unpaired positives (none) against unpaired negatives (all the hard negatives) and kept the
smaller: **zero**. Measured on a stand-in of the real shape, 40 pairs plus 200 hard negatives kept
all 40 pairs and **none** of the 200.

Nothing would have raised. The build would have succeeded, every fold would have been balanced, and
the single most valuable source would simply have been absent — leaving a dataset of advisory pairs
that teaches "fixed or not" and misses exactly what Mid-1 measured: 15 of 23 popular benign servers
landing in REVIEW on a function that merely *looks* like a sink. Half is a deliberate floor, not a
tuned value: enough that the operational signal is always present, while leaving room for the pairs
the bias check needs. Whichever kind runs short, the other fills the gap, so 1:1 still holds.

**A negative taken from a pair always arrives with its own positive.** The plan's pairwise bias
check — Model C must score the fix *lower* than the vulnerable version, reported as pairwise
accuracy — needs both halves of the same function. So positives are drawn from the chosen pairs
first and any shortfall filled from the rest, rather than picking the two sides independently. Both
halves land in the same fold because they share a repository and folds are assigned by repository;
a test asserts that rather than relying on it. `pairs_kept:fold<N>` in `MANIFEST.json` is the
size of the bias check.

**A pair whose other half was already dropped is demoted, not kept for free.** Length limits, the
internal dedup and the overlap check all remove rows. What is left is a single, and it is counted as
one (`half_pairs_demoted_to_singles`) instead of quietly enjoying the pair exemption.

**Payloads are assigned round-robin, not sampled.** Sampling with replacement would leave some of
the 509 payloads used ten times and others never. That wastes the variety the harvest went and got,
and it makes a per-family slice of the results depend on the draw rather than on the data. The pool
is sorted and then shuffled under the fixed seed, so the assignment is reproducible and does not
depend on the order the harvest happened to emit rows in. The three transplant positions cycle
independently, so no payload family is tied to one position.

**One carrier description yields one pair.** Forks and templates repeat a description verbatim.
Keeping each copy gave one carrier two poisoned twins against one clean row; the dedup then
collapsed the clean side, broke both pairs, and the balance step discarded the halves. Collapsing
the carrier up front is both cheaper and what was actually meant.

---

## 6. Three things worth stating plainly

**The hard negatives matter more than the advisory pairs.** Mid-1 measured 15 of 23 popular benign
servers landing in REVIEW, almost always on a function that merely *looks* like a sink. Advisory
pairs teach "fixed or not". Functions that call `subprocess.run` or `cursor.execute` and are
perfectly safe teach "flagged but fine", which is the judgement the REVIEW queue actually needs. So
those negatives are *selected* by the project's **own** sink tables, not a list invented here: the
Python table is imported from `ast_taint_analyzer/src/ast_taint/config.py`, so a hard negative is by
construction a function that analyzer would flag. The JS/TS table is transcribed from
`src/mcpsecure/analyzers/builtin/ts_taint.js`, and four tests read that file and fail if the
transcription drifts. One of them caught the transcription already missing 15 of the 42 `fs` sink
names.

**And they are *labelled* by measurement, not by assumption** (`taint_label.py`). Selecting a
function that calls a sink is not the same as knowing the claim against it is false. Every one of
these comes from a server with no advisory, and the plan's rule — label it a false positive — rests
on "no advisory means not vulnerable". MCP servers are famously under-audited and Mid-1 found real
problems in them, so that assumption is weak, and labelling a genuine `os.system(tool_input)` as
safe would teach Model C to approve what it exists to catch. So the project's analyzers are asked
instead, and the answer splits three ways:

Measured on the 3,306 functions the first pass harvested:

| verdict | n | share | label | what it means |
|---|---|---|---|---|
| `not_reachable` | 2,776 | 84.0% | 0 | tool input never reaches the sink: literal arguments, a parameterized query, a helper nothing calls. A true false positive, and the most useful kind — a lexical scanner still flags it. |
| `sanitized` | 14 | 0.4% | 0 | it reaches the sink through `shlex.quote`, `execFile` with an array and `shell: false`, or `path.resolve` plus a containment check. |
| `reachable_unsanitized` | **480** | **14.5%** | **none** | tool input reaches the sink with no sanitizer on the path. **Excluded, not labelled either way.** |
| `unknown` | 36 | 1.1% | none | the file was not in the cache, or the function could not be located in it. |
| `error` | 0 | 0.0% | none | the analyzer refused; a parse failure is not a clean bill of health. |

**2,790 usable hard negatives of 3,306.** The assumption this replaced was not a theoretical worry:
without the measurement, all 480 of that third group would have been labelled "safe false alarm", so
roughly **one row in seven** would have taught Model C to approve a finding the project's own
analyzer considers actionable.

**What those 480 are, stated precisely.** They are *not* 480 confirmed vulnerabilities, and calling
them that would be the same kind of guess in the other direction. Of the 671 hits inside them, **664
are MEDIUM severity and only 4 are HIGH**, and the sinks are dominated by file paths and URLs:

| sink | hits |
|---|---|
| `pathlib.Path` | 274 |
| `open` | 66 |
| `fs.readFileSync` | 55 |
| `urllib.request.urlopen` | 39 |
| `urllib.request.Request` | 27 |
| `fetch` | 24 |

`Path(arg)` or `fs.statSync(arg)` in a file tool whose documented job is reading a path the caller
gives it is ambiguous by nature. Whether it is traversal depends on a containment check the analyzer
may not recognise, on whether the server is sandboxed, or on unrestricted access being the point.
What the measurement establishes is narrow and still decisive: **nothing here supports calling them
false positives**, which is all that was needed.

**They are kept, not deleted.** Every one stays in `mcp_benign_labelled*.jsonl` with `label: null`
and its verdict, because this is exactly the population Model C exists to triage — the ambiguous
middle a reviewer actually faces. `RESULTS_model_c_v1.md` should score Model C against them as an
*unlabelled* set and report what share it confirms versus rejects. That measures the plan's
"disagreement rate with the source analyzer" on real analyzer findings without anyone having to
assert ground truth.

By language the exploitable share is 12.2% of Python (336/2,763), 32.3% of JavaScript (135/418) and
7.2% of TypeScript (9/125). The JavaScript figure is concentrated rather than systematic — 21 of
those 135 come from one repository and 15 from another — so it reflects a few permissive servers,
not a difference between the two analyzers.

Only 14 rows were *sanitized*, against 2,058 that mention a sanitizer somewhere in the file. The
file-level signal the harvest records is therefore a poor proxy, and the path-level answer is the
interesting one: safety in these servers comes overwhelmingly from **not passing tool input to the
sink at all**, not from cleaning it on the way.

The builder will not accept unmeasured negatives without `--allow-unmeasured-negatives`, which
records `hard_negatives_measured: false` in `MANIFEST.json`.

**Whole files are analysed, not functions, and that was learned the hard way.** Both analyzers
resolve sink names through the file's imports. Handed a function on its own, the TS analyzer cannot
resolve `cp.execSync` without the `require` and reports nothing; the Python one misses an aliased
import such as `sp.run`. Either way the row comes back *falsely clean* — on exactly the rows where
being wrong costs the most. Two tests pin the difference. The whole file is re-read from the
harvest's API cache, so the correction costs no requests.

**Preference manipulation (PMA) is not covered.** The plan allows one exception to "no
self-written training examples" for a small hand-written PMA set. A set small enough to hand-write
is too small to fit a threshold on — `t_c` and `t_r` are chosen to hit precision and NPV targets of
0.90, which a few dozen examples cannot establish. So Model C will return `uncertain` for PMA and
the gap is reported rather than papered over with a number drawn from a handful of rows. This is the
plan's own documented fallback, and `fyp/ownership/mustafa.md` §3 lists it as a predicted gap.
`metadata_mismatch` is likewise structural — declared tools versus code — and not a text
classification; it stays with the policy engine.

---

## 7. Reproducing this

```bash
cd training/model_c
python build_exclusions.py --model-a <v1> <v11> <v12> --model-b <v8> <v83>
python harvest_text.py catalogs                                 # catalog_exclusions.json
python harvest_text.py injections                               # injection_payloads.jsonl
python harvest_text.py registry                                 # registry_servers.jsonl (long)
gh auth login                                                   # then the GitHub stages:
python harvest_ghsa.py advisories --since 2024-01-01            # ghsa_index.jsonl
python harvest_ghsa.py functions                                # ghsa_pairs.jsonl
python harvest_text.py tools --limit 400                        # hash-ordered sample
python harvest_text.py tools --limit 400 --suffix _b            # a second pass, optional
python taint_label.py                                           # mcp_benign_labelled.jsonl (no API calls)
python build_c_dataset.py --reference <v1> <v11> <v12> <v8> <v83>
python -m unittest discover -s tests                            # 312 tests
```

`taint_label.py` needs `node` on PATH for the JS/TS half; it reads every file back out of
`.cache/`, so it makes no API calls and can be re-run freely while thresholds are being chosen.

`raw/` and `data/*.jsonl` are not in git: they are third-party code under their own licences, and
tens of megabytes. `data/MANIFEST.json` is committed and carries every count and sha256 this report
quotes, so the numbers stay checkable without the rows. Rebuilding is deterministic — seed 20261203,
and a test asserts two runs of the same input produce byte-identical files.
