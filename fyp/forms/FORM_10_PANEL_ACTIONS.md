# Form 10: Panel Action Register

FYP Handbook 2026, Auxiliary Forms, Form 10. The carried record of panel and supervisor feedback, updated
before every evaluation. The panel checks only **Status** and **Evidence link / note**, then marks
**Panel status** (Accepted / Carry forward). Later evaluations score whether this register was addressed with
evidence; they do not repeat old comments.

Project F26-053 MCP Secure · Updated for **FYP-1 Final** · Status: Open / Done / Partly / Rejected.
The same register is in the report as Appendix A (Table A.1).

| Action ID | Raised at | Required action / criticism | Owner(s) | Due by | Status | Evidence link / note | Panel status |
|---|---|---|---|---|---|---|---|
| 1 | FYP-1 defence | Improve presentation skills | All | Each evaluation | Partly | Rehearsed demonstration script; fallback demonstration video | Accepted / Carry forward |
| 2 | FYP-1 defence | Study and use modern terms | All | FYP-1 Mid | Done | Report Ch. 2, §6.4.3 (MCP spec, CWE, GHSA terms) | Accepted / Carry forward |
| 3 | FYP-1 defence | Clear scope; define malicious and ambiguous servers | All | FYP-1 Mid | Done | Report §1.6, §6.4.3, §6.7.2 (three threats; six CWE classes; ambiguous = REVIEW band) | Accepted / Carry forward |
| 4 | FYP-1 defence | Articulate the novelty | All | FYP-1 Mid | Done | Report §2.4–2.5 | Accepted / Carry forward |
| 5 | FYP-1 defence | Well-defined use case; justify the trust scoring | All | FYP-1 Mid | Done | Report §4.3, §6.7.2 | Accepted / Carry forward |
| 6 | FYP-1 defence | Ensure the safety of the system: protect the marketplace from attacks, verdict manipulation and halting or misleading its models | Talha, Muhammad | FYP-1 Final; rest FYP-2 | Partly | Report §9.10.1, Table 9.6 (each attack, its control, what remains); NFR-S1–S6 (§4.5.4); hardening and key handling in Table 10.1. Summary below | Accepted / Carry forward |
| 7 | FYP-1 Mid (supervisor) | Tweak a few design diagrams | Talha (figures) | FYP-1 Final | Done | Fig 3.1 updated to the delivered work; Figs 5.1, 5.2, 5.3, 5.5: overlapping labels and names fixed; Fig 5.10: Model C triage as an *opt* fragment; Fig 5.12: description check added; sequence-diagram labels (incl. Fig F.1) clear of lifelines | Accepted / Carry forward |

## Item 6 in short: what protects the marketplace

| Attack | Control in place (code) | Remaining (FYP-2) |
|---|---|---|
| A submitted server attacks the scanner | Code parsed, never executed; git with hooks off, symlinks as files, no submodules, `protocol.allow=never`, 120 s timeout; 400 KB/file, 5,000 files, 20 MB caps (`src/mcpsecure/ingest/sources.js`, `select.js`) | Container with outbound access only to the git host |
| Halting the models | 30 open scans per IP per hour; per-analyser timeouts (`config/analyzers.json`); Model A ≤ 64 windows per text; required analyser down → REVIEW, never PASS (`required_analyzer_unavailable`); dead services restarted (`service_guard.js`, B-P6) | Job queue with a per-publisher concurrency limit |
| Misleading the models | Fixed policy caps an uncorroborated Model B score at 0.55; Model C advisory and confirm-only; the models are classifiers, so text cannot instruct them | Adversarial evaluation (paraphrased, obfuscated attacks) |
| Replacing a model or the policy | SHA-256-pinned models; unpinned → REVIEW (`unpinned_analyzer_version`); ruleset hash in every scan record | — |
| Bypassing the gate / self-approval | Listings only via scanned submissions (`POST /api/servers` → 410); verdict fields not writable by publishers; admin role re-read per request; REVIEW decision needs admin + note (`review_decisions`) | Sign and log admin decisions |
| Rug pull after approval | Fingerprint change → watcher re-scan → old PASS superseded | Scheduled watcher; re-scan on listing-text edits |
| Tampering with verdict records | Ed25519 attestations bound to the fingerprint; Merkle log with inclusion proofs | Testnet anchoring; signing key from the environment |
| Account and web attacks | bcrypt; listing text escaped; no hard-coded session secret; model services on 127.0.0.1 | Login rate limit; CSP headers; CSRF token |
