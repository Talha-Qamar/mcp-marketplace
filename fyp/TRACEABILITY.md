# Traceability: requirement → module → test → status

Requirements are the FR/NFR tables of the FYP-1 report (`F26_053`, §4.4–4.6). For each one, this file lists the
code that implements it, the tests that check it, its status on `final1/integration`, and the acceptance check
from the report. Last updated 2026-12-06 (policy-v8, Model A v1.3, Model B v8.2, Model C v1 trained, confirm-only).

**Test ids.** `T:` is a Node test (`test/<file>`, run by `npm test`), `P:` is the AST analyzer's pytest suite,
`E:` is a browser test (`tests/e2e/<spec>`, run by `npm run test:e2e`), `ADV:` is an adversarial case
(`eval/adversarial/<case>`, `npm run eval:adversarial`), and `A-`/`B-` ids are rows of `eval/TEST_CASES.md`
§2–3. Results of the last full run are in `eval/TEST_CASES.md` §1.

**Status.** *Done*: implemented and tested. *Done (stub)*: wired and tested against a stand-in; the real component
is pending. *Partial*, *Simulated*, *Pending*: as written, with the reason.

## Module M1: Marketplace (user interface)

| Req | Requirement (short) | Module / files | Tests | Status | Acceptance check |
|---|---|---|---|---|---|
| FR-1.1 | register and sign in | `src/routes/auth.js`, `public/register.html` | T:api.test.js "marketplace API …" | Done | register sets a session; `GET /api/auth/me` returns the user |
| FR-1.2 | log in and out | `src/routes/auth.js`, `public/login.html` | E:gate.spec.js "the login form works at the clean URL /login" | Done | wrong password refused; logout ends the session |
| FR-1.3 | publisher role; review actions admin-only | `src/routes/auth.js`, `src/routes/submissions.js` (`requireAdmin`) | E:gate.spec.js "a publisher cannot read or decide on someone else's submission" | Done | a publisher calling the decision API gets 403 |
| FR-1.4 | Publish while logged out → login | `public/publish.html` | E:gate.spec.js "publishing requires a login" | Done | "publishing requires a login" shown |
| FR-2.1 | catalogue shows approved servers only | `src/routes/api.js`, `src/mcpsecure/listing.js` | T:listing.test.js "listing state follows the verdict"; E:gate.spec.js "FAIL preset: rejected and never listed" | Done | FAIL and pending servers absent from /servers |
| FR-2.2 | text search | `src/routes/api.js`, `public/servers.html` | manual | Done | query returns matching names only |
| FR-2.3 | filter, sort, page | `src/routes/api.js`, `public/servers.html` | manual | Done | each filter narrows the result set |
| FR-2.4 | server detail page tabs | `public/server-detail.html`, `public/js/components.js` | manual | Done | all tabs render for a seeded server |
| FR-2.5 | Security tab: verdict, policy, analyzers, history | `public/js/app.js`, `src/mcpsecure/store.js` | manual | Done | fields match the stored scan record |
| FR-2.6 | install instructions and counter | `public/js/components.js`, `src/routes/api.js` | manual | Done | install counter increments |
| FR-3.1 | submit a server | `src/routes/submissions.js`, `src/mcpsecure/submissions.js` | T:api.test.js "marketplace API: scan stream, gate, supersede, admin decision"; E:gate.spec.js PASS/FAIL/REVIEW presets | Done | valid form returns 202 with an event stream |
| FR-3.2 | HTTPS URLs on allowed hosts only | `src/mcpsecure/ingest/` (source checks) | T:ingest_security.test.js "only public https URLs on allowed git hosts are accepted"; "refs and subdirectories cannot inject git options" | Done | `http://` or unknown host refused |
| FR-3.3 | new listing hidden until the verdict allows | `src/mcpsecure/listing.js` | T:listing.test.js "listing state follows the verdict" | Done | not in catalogue while scanning |
| FR-3.4 | resubmission = new version; other owner refused | `src/mcpsecure/submissions.js` | T:api.test.js (supersede) | Done | second owner gets 409 |
| FR-3.5 | no publication that bypasses the gate | `src/routes/api.js` | T:api.test.js | Done | `POST /api/servers` returns 410 |
| FR-4.1 | stream progress stage by stage | `src/routes/submissions.js` (SSE), `src/mcpsecure/orchestrator/pipeline.js` (`onStage`) | E:scan.spec.js "scan page: … streams live stages and ends in …" (4 cases) | Done | every stage event arrives before the result |
| FR-4.2 | outcome panel with next step | `public/js/mcpsecure.js` | E:gate.spec.js PASS/FAIL/REVIEW presets | Done | each preset shows its panel |
| FR-4.3 | explain every verdict (rules, threat, analyzer, raw and effective score, file, line, path) | `public/js/mcpsecure.js` (`renderVerdictEvidence`, `renderTextEvidence`), `src/mcpsecure/engine.js` | T:evidence.test.js (4 cases) | Done | evidence panel lists all findings. Final-1 adds Model A evidence (key sentence, indicators, normalisation), the desc_capability claim, and why a score was adjusted |
| FR-4.4 | flagged lines in a code view; fix lines marked | `src/mcpsecure/engine.js` (`evidenceFiles`), `public/js/mcpsecure.js` (`renderCodeView`) | T:evidence.test.js "a counted finding marks its line"; "ground truth: … whether the flagged code is the code the fix changed" | Done | flagged line of mcp-maigret matches its fix |
| FR-4.5 | download signed attestation / rejection record | `public/js/mcpsecure.js` (`downloadAttestation`), `src/routes/mcpsecure.js` | manual | Done | downloaded JSON verifies |
| FR-7.1 | admin review queue with evidence | `public/admin.html`, `src/mcpsecure/submissions.js` (`reviewQueue`) | E:gate.spec.js "REVIEW preset → admin queue → note required → approve → listed" | Done | REVIEW preset appears in the queue. Final-1: each card also shows Model C's advice, marked advisory |
| FR-7.2 | approve/reject with a required note | `src/routes/submissions.js`, `src/mcpsecure/submissions.js` (`decide`) | E:gate.spec.js (same case) | Done | empty note refused; approve lists the server |
| FR-7.3 | store each decision | `src/mcpsecure/submissions.js`, `database/schema.sql` (`review_decisions`) | T:api.test.js (admin decision) | Done | row in `review_decisions` |
| FR-7.4 | admin dashboard counts | `public/admin.html`, `src/routes/mcpsecure.js` (stats) | manual | Done | counts equal database totals |

## Modules M2–M4: Ingestion, threat detection, policy

| Req | Requirement (short) | Module / files | Tests | Status | Acceptance check |
|---|---|---|---|---|---|
| FR-5.1 | fetch exactly the pinned commit; no hooks, symlinks, submodules | `src/mcpsecure/ingest/` | T:ingest.test.js "symlinks are never followed …"; T:ingest_security.test.js (3 cases) | Done | commit recorded; symlink never followed |
| FR-5.2 | select Py/TS/JS, skip vendored, record skips | `src/mcpsecure/ingest/` | T:ingest.test.js "test-helper directories are deferred"; T:ingest_security.test.js "a code file over the size limit is reported as skipped code"; ADV:s04, s05 | Done | skipped list in the bundle |
| FR-5.3 | discover tools; compare with declared | `src/mcpsecure/ingest/`, `src/mcpsecure/analyzers/builtin/ingest_checks.js` | T:ingest.test.js (tool discovery, 9 cases) | Done | mismatch reported by ingest checks |
| FR-5.4 | content fingerprint | `src/mcpsecure/ingest/` | T:ingest.test.js "the content fingerprint covers code"; "a README-only change leaves the content fingerprint unchanged"; E:watcher_verifier.spec.js "watcher: a docs-only update keeps the fingerprint …" | Done | docs-only change keeps it; code change alters it |
| FR-5.5 | taint flows to sinks (Python, TS/JS) | `ast_taint_analyzer/`, `src/mcpsecure/analyzers/builtin/ts_taint.js` | P:341 tests (`ast_taint_analyzer/tests/`); T:ts_taint.test.js (7 cases); ADV:p01–p14, t01–t04 | Done | 20/20 must-flag, 0/10 must-not-flag |
| FR-5.6 | Model B scores tool functions (6 CWE classes) | `model_b_service/` (:8765) | B- rows in `eval/TEST_CASES.md` §3; T:pipeline.test.js "demo verdicts" (needs the Model B venv) | Done | F1 above the rule-only baseline on the held-out set |
| FR-5.7 | Model A classifies tool descriptions (benign / poisoning / PMA) | `model_a_service/` (:8703), `config/analyzers.json` (`model_a`) | A-01…A-16, A-R1, A-R2, A-E1… in `eval/TEST_CASES.md` §2; ADV:x01–x08; `npm run conformance -- --url http://127.0.0.1:8703` | Done (Final-1) | per-class results on the held-out MCPTox/MPMA split (`eval/TEST_CASES.md` §2.3) |
| FR-5.8 | Model C triages REVIEW; advisory only | slot `model_c` in `config/analyzers.json` (:8704), `src/mcpsecure/orchestrator/pipeline.js` (triage stage), `model_c_service/` (trained v1), `scripts/model_c_stub.py` (test double), `public/js/mcpsecure.js` (`renderModelC`) | T:model_c.test.js "Model C on and off: identical verdict and policy on every demo and adversarial case"; "Model C down: the scan completes, triage is \"unavailable\", the verdict is unchanged" | Done. The trained Model C v1 (`sha256:1a5297a9…`, confirm-only, PR #12) serves on :8704; conformance passes against it, and the live REVIEW scans of 6 Dec 2026 ran with it (report §7.6). The invariance test keeps the stub on purpose, because only a stub can be forced to recommend reject and approve | agent output never changes PASS/FAIL (checked over every demo and adversarial case, with the stub recommending reject and approve) |
| FR-6.1 | exactly one verdict per scan | `src/mcpsecure/policy/engine.js` | T:policy.test.js (all 28); T:pipeline.test.js | Done | every recorded scan has one verdict |
| FR-6.2 | versioned ruleset; ruleset and model hashes recorded | `src/mcpsecure/ruleset.json` (`policyVersion`, `analyzerPins`), `src/mcpsecure/engine.js` | T:policy.test.js "a Model B whose artifact hash is not pinned … cannot PASS"; "v8: the policy version is policy-v8"; E:scan.spec.js (policy version shown) | Done | hashes present in each record |
| FR-6.3 | REVIEW, never PASS, when an analyzer is down, coverage is short or no tools | `src/mcpsecure/policy/engine.js` (`require_*` rules), `src/mcpsecure/orchestrator/client.js` | T:orchestrator_failures.test.js (8 cases); T:policy.test.js "a required analyzer that did not run blocks PASS", "no code coverage …", "no MCP tools discovered is REVIEW", "skipped code files and runtime-built descriptions block PASS" | Done | analyzer stopped → REVIEW |
| FR-6.4 | classifier finding capped unless a taint analyzer agrees | `ruleset.json` (`model_b_requires_corroboration`, `ts_taint_requires_model_b`) | T:policy.test.js "an uncorroborated Model B fail-level finding is capped to REVIEW" and the v6 cases | Done | 0.96 capped to 0.55 |
| FR-6.4 (text, Final-1) | text-threat rules: Model A poison ≥ fail → FAIL; PMA alone ≤ REVIEW; `indicator_rule` / `metadata_mismatch` alone = REVIEW | `ruleset.json` (policy-v8: `model_a_poison_fail`, `pma_at_most_review`, `indicator_rule_review`, `metadata_mismatch_review`), `policy/engine.js` (`hard_fail` filters, `clamp_findings`) | T:policy.test.js "v8: …" (10 cases); ADV:x08 | Done | each case decides as stated; removing a rule flips its case |
| FR-6.5 | listing state from the verdict | `src/mcpsecure/listing.js` | T:listing.test.js; E:gate.spec.js PASS/FAIL presets | Done | PASS listed, FAIL never listed |

## Modules M5–M6: Trust layer, re-verification, external service

| Req | Requirement (short) | Module / files | Tests | Status | Acceptance check |
|---|---|---|---|---|---|
| FR-8.1 | Ed25519 signature on each PASS | `src/mcpsecure/crypto.js`, `src/mcpsecure/canonical.js` | T:canonical.test.js (3 cases); manual verify | Done | signature verifies with the published key |
| FR-8.2 | append-only Merkle log, signed tree head | `src/mcpsecure/crypto.js` / log store | manual | Done | tree size grows by one per PASS |
| FR-8.3 | inclusion proof | log store, `src/routes/mcpsecure.js` | manual | Done | proof recomputes the signed root |
| FR-8.4 | verify in the browser | `public/attestations.html`, `public/verifier.html` | manual | Done | explorer shows both checks passed |
| FR-8.5 | anchor on a public testnet | `src/mcpsecure/` anchor interface | — | Simulated | transaction visible on a testnet explorer |
| FR-8.6 | sign and log FAIL/REVIEW and admin decisions | — | — | Pending (Iteration 2) | every decision has a log entry |
| FR-9.1 | watcher table | `public/watcher.html`, `src/routes/mcpsecure.js` | E:watcher_verifier.spec.js | Done | table matches `mcs_watcher_rows` |
| FR-9.2 | detect a new commit without cloning | `src/mcpsecure/submissions.js` (`pollWatched`) | E:live_testbed.spec.js "rug pull: … Poll Now suspends the listing" (needs network) | Done | `new_commit` reported after a push |
| FR-9.3 | changed server goes through the same gate | `src/mcpsecure/submissions.js` | E:watcher_verifier.spec.js "watcher: … bait-and-switch re-scans and FAILs" | Done | new submission queued for the author |
| FR-9.4 | keep approved version listed; suspend if the new one fails | `src/mcpsecure/listing.js`, `submissions.js` | E:watcher_verifier.spec.js (bait-and-switch); T:pipeline.test.js (bait overlays) | Done | bait-and-switch: listing suspended |
| FR-9.5 | supersede older PASS attestations | `src/mcpsecure/store.js` | T:api.test.js (supersede) | Done | SUPERSEDED badge in history |
| FR-9.6 | poll on a schedule | — (`pollWatched` runs on "Poll Now" only) | — | Pending (Iteration 2) | change detected within one polling period |
| FR-10.1 | external verification returns verdict, evidence, attestation id | `src/routes/mcpsecure.js` (`/verify-external`) | E:watcher_verifier.spec.js "verifier: an external candidate is scanned but never onboarded" | Done | response contains all three |
| FR-10.2 | never onboard an externally verified server | same | same | Done | no external slug in the catalogue |
| FR-10.3 | rate-limit per client | `src/routes/mcpsecure.js` (`scanRateLimit`) | manual | Done | 31st request in an hour gets 429 |
| FR-10.4 | record every external request | `src/routes/mcpsecure.js`, `mcs_external_requests` | manual | Done | row in `mcs_external_requests` |
| FR-10.5 | preview scan without an account | `public/verify.html`, `/scan-preview` | manual | Done | preview verdict shown, nothing listed |
| FR-10.6 | `verify_mcp_server` as an MCP tool | Verify page "MCP Endpoint Inspector" (transport simulated; the verdict comes from a real `/verify-external` scan) | — | Final-2 | an MCP client calls the tool and gets a verdict |

## Non-functional requirements

| Req | Requirement | Module / files | Tests | Status | Measure |
|---|---|---|---|---|---|
| NFR-R1 | malformed server → structured error, scan process keeps running | `src/mcpsecure/orchestrator/client.js`, `src/mcpsecure/ingest/` | T:orchestrator_failures.test.js (HTTP 500, invalid JSON, schema-violating result, invalid health, hang past timeout, unreachable); T:resilience.test.js "a submission interrupted by a crash is re-queued" | Done | 100% of malformed fixtures handled without an unhandled exception |
| NFR-R2 | deterministic verdict | `policy/engine.js` (pure), analyzer services (sorted output) | T:policy.test.js "the policy is deterministic"; T:ingest.test.js "ingestion is deterministic"; T:ts_taint.test.js "deterministic"; P:test_determinism.py; conformance "deterministic across two runs"; T:resilience.test.js "determinism: a real repository …" | Done | identical output over 50 runs and five hash seeds |
| NFR-R3 | dependency failure → REVIEW, never PASS | `ruleset.json` (`required_analyzer_unavailable`), `local_services.js` + `service_guard.js` (B-P6) | T:orchestrator_failures.test.js; T:services.test.js "B-P6: …" (3 cases), "the AST service keeps answering after its stderr pipe is closed"; T:model_c.test.js "Model C down …" | Done | fail-closed rule `required_analyzer_unavailable` |
| NFR-U1 | every finding locatable | `public/js/mcpsecure.js`, `engine.js` | T:evidence.test.js | Done | file, line, sink and taint path shown |
| NFR-U2 | verify an attestation in the browser | `public/verifier.html` | manual | Done | one page, no tools |
| NFR-U3 | progress while scanning | SSE in `src/routes/submissions.js` | E:scan.spec.js | Done | each stage appears as it finishes |
| NFR-U4 | wording never overclaims | `public/js/mcpsecure.js` (verdict texts) | E:scan.spec.js | Done | PASS reads "no rule fired", not "safe" |
| NFR-P1 | bounded scan time | whole pipeline | `eval/results/run7gpu.md` | Done | median < 30 s (measured median 3.6 s, P95 26.9 s) |
| NFR-P2 | local inference | `model_a_service/`, `model_b_service/`, Model C slot | conformance (local URLs); `HF_HUB_OFFLINE=1` in the launcher recipes | Done | no external inference call in the scan path |
| NFR-P3 | new-version check without a clone | `pollWatched` (`git ls-remote`) | E:live_testbed.spec.js | Done | `git ls-remote` only |
| NFR-S1 | analysed code never executed | `ast_taint_analyzer/` (parse only), `ts_taint.js` (TypeScript compiler API) | P:test_analyzer.py; report Appendix B.2 | Done | no exec, eval or subprocess on analysed content |
| NFR-S2 | scanned content stays in the deployment | analyzer slots point at 127.0.0.1 by default (`config/analyzers.json`) | conformance against local services | Done | no third-party call in the scan path |
| NFR-S3 | signing key out of git | `.gitignore` (`database/mcs_key.json`) | — | Done | the key file is git-ignored |
| NFR-S4 | tamper-evident attestations | `crypto.js`, `canonical.js` | T:canonical.test.js; manual tamper check | Done | any change breaks the signature or the proof |
| NFR-S5 | no clear-text passwords | `src/routes/auth.js` (bcrypt) | manual | Done | bcrypt hashes only |
| NFR-S6 | admin actions need the admin role | `requireAdmin` in `src/routes/submissions.js` | E:gate.spec.js "a publisher cannot … decide on someone else's submission"; E:xss.spec.js "attacker-controlled listing text is never executed" | Done | role re-read from the database on each request |

## Gaps this table shows

- **Manual only.** FR-2.2–2.6, FR-4.5, FR-7.4, FR-8.1–8.4, FR-10.3–10.5, NFR-U2, NFR-S5 have no automated test.
  Each is a candidate for a small Node or browser test.
- **Pending by plan.** FR-8.5 (real testnet), FR-8.6, FR-9.6, FR-10.6 (Final-2).
- **Model C.** The trained service has landed. Conformance on :8704 passes against it. T:model_c.test.js still uses
  the stub by design (see FR-5.8), so the trained model's own advice has no automated end-to-end test yet; a
  candidate is one REVIEW fixture asserting `engine: model` and an `uncertain` per out-of-scope finding.
