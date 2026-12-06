# FYP-1 final report v2.0: model diagrams

Four figures for the report. Every value is taken from the model cards, `MODEL_B_REPORT.md`, `ruleset.json` and
`config/analyzers.json` at `main` @ `43e747b` (tag `v1.0-fyp1-final`). The model code and cards did not change
between that commit and `final1/models-abc` @ `b4cbe45`. "IPI" in Figure 1 is NVIDIA's indirect prompt-injection set.

**Sources and images.** Figures 1–3 are Mermaid flowcharts (the blocks below). Figure 4 is drawn by
`make_charts.py` (matplotlib), which holds every value next to the file it came from. Ready-made PNGs at 300 dpi,
sized for the 5.27 in text column the Handbook §8 margins leave (A4, left 2.0 in, right 1.0 in), with text at
8 pt or larger when inserted at full text width, are in `png/`. They are plain greys and print in black
and white.

**Re-rendering after an edit:**

```bash
node fyp/diagrams/render_flowcharts.js              # Figures 1-3 (needs Playwright's Chromium and internet for Mermaid)
python fyp/diagrams/make_charts.py                  # Figure 4a-4d (needs matplotlib)
```

A single flowchart can also be pasted into <https://mermaid.live> and exported from *Actions → PNG / SVG*.

Anything the code or the cards could not confirm is marked **[VERIFY]**.

---

## Figure 1. Tool-Description Classifier (Model A): data and training pipeline

```mermaid
---
config:
  theme: neutral
  flowchart:
    wrappingWidth: 400
    nodeSpacing: 30
    rankSpacing: 28
---
flowchart TB
    S1[("<b>Benign</b> (15,254)<br/>real MCP tool descriptions,<br/>246 repos + 2 catalogs")]
    S2[("<b>Poison</b> (5,425)<br/>MCPTox + transplants,<br/>Gandalf / Mosscap,<br/>NVIDIA IPI")]
    S3[("<b>PMA</b> (5,283)<br/>MPMA, Faghih et al.;<br/>LLM-written PMA<br/>+ neutral twin")]
    B["<b>build_v13.py</b><br/>drop near-duplicates of test text<br/>(word 5-gram Jaccard ≥ 0.8)<br/>3 group-disjoint folds"]
    N["<b>textunit.py</b><br/>name + description + parameters<br/>NFKC, hidden characters removed"]
    T["<b>Fine-tune DeBERTa-v3-base</b> (full)<br/>2 sigmoid outputs: poison, PMA<br/>510-token windows, stride 384"]
    TH["<b>Thresholds from out-of-fold scores</b><br/>OOF macro PR-AUC 0.997<br/>poison: review 0.07 · fail 0.99<br/>PMA: review 0.43 · never FAIL"]
    F["<b>Final fit on all training data</b><br/>hash 7954c15e…df89<br/>pinned in ruleset.json"]
    L["<b>Locked tests, scored once</b><br/>test_mcptox · test_pma<br/>test_ood · wild_eval (diag.)"]
    SV["<b>Model A service :8703</b><br/>review 0.40 / fail 0.75 scale<br/>override phrases: ≤ REVIEW"]
    P["<b>policy-v8</b><br/>model_a_poison_fail<br/>pma_at_most_review<br/>indicator_rule_review"]
    S1 & S2 & S3 --> B
    B --> N --> T --> TH --> F
    F --> L
    F --> SV --> P
```

**Caption.** Figure 1: Data and training pipeline of the Tool-Description Classifier (Model A v1.3). Drawn from the
code at `main` @ `43e747b`.

**Files read:** `model_a_service/MODEL_CARD.md` (header table, training data, checks, evaluation),
`training/model_a/build_v13.py` (de-duplication, fold assignment), `training/model_a/textunit.py` (NFKC, hidden characters),
`training/model_a/kaggle_v13/model-a-v13.py`, `src/mcpsecure/ruleset.json` (`analyzerPins.model_a`, rule ids),
`config/analyzers.json`.

**[VERIFY]:** none. Optional detail for the text: the training script lists DeBERTa-v3-base at learning rate 2e-5,
up to 3 epochs, batch 8, fp32, `transformers` 4.57.1. Those values come from the sweep table in the script, so check
them against the Kaggle run log before quoting them.

---

## Figure 2. Vulnerable-Code Classifier (Model B): data and training pipeline

```mermaid
---
config:
  theme: neutral
  flowchart:
    wrappingWidth: 400
    nodeSpacing: 30
    rankSpacing: 28
---
flowchart TB
    S1[("<b>Vulnerable / fixed</b><br/>GHSA / OSV fix<br/>commits, SVEN")]
    S2[("<b>MCP-specific</b><br/>GHSA MCP CVEs,<br/>hand-curated MCP set")]
    R["<b>Manual label review</b><br/>2,855 verdicts; keep a pair only<br/>if the vulnerable function<br/>itself holds the flaw"]
    POOL["<b>Train pool</b>: 29,058 functions, 694 repos<br/>1,213 vulnerable, ≤ 12 pairs per repo/class<br/>cmdi 268 · path 443 · ssrf 145<br/>codei 122 · sqli 128 · deser 107<br/>+ safe code: ordinary MCP functions, risky<br/>APIs with literal args (not pair-reviewed)<br/>+ 1,280 synthetic (640 cmdi), training only<br/>3 repo-grouped folds"]
    T["<b>UniXcoder-base + LoRA</b> (r 32, α 64)<br/>multi-label head, 6 CWE classes<br/>510-token windows, stride 256<br/>AdamW 2e-4, ≤ 6 epochs"]
    TH["<b>Per-class thresholds (out of fold)</b><br/>OOF macro PR-AUC 0.773 ± 0.010<br/>fail: best F2, precision ≥ 70%,<br/>≤ 0.5% of ordinary code flagged<br/>review: precision ≥ 50%"]
    F["<b>Final model on all data</b><br/>adapter merged, hash 3276ec25…7289<br/>pinned in ruleset.json"]
    L["<b>Held-out tests, once</b><br/>test_mcp_new (25 MCP repos)<br/>test_v6 · test_fresh_cmdi"]
    SV["<b>Model B service :8765</b><br/>per-function, per-class score"]
    P["<b>policy-v8</b><br/>model_b_requires_corroboration<br/>ts_taint_requires_model_b"]
    S1 & S2 --> R
    R --> POOL --> T
    T --> TH --> F
    F --> L
    F --> SV --> P
```

**Caption.** Figure 2: Data and training pipeline of the Vulnerable-Code Classifier (Model B v8.2). Drawn from the
code at `main` @ `43e747b`.

**Files read:** `model_b_service/MODEL_CARD.md` (header, training data, evaluation), `MODEL_B_REPORT.md`
(summary table, §5.2 hyper-parameters, §5.3 protocol), `src/mcpsecure/ruleset.json`.

**[VERIFY]:** none.

---

## Figure 3. Verification Agent (Model C): data and training pipeline, and its scope

```mermaid
---
config:
  theme: neutral
  flowchart:
    wrappingWidth: 400
    nodeSpacing: 30
    rankSpacing: 28
---
flowchart TB
    S1[("<b>GHSA advisories</b><br/>vulnerable / fixed pairs<br/>221 repos kept, 83 dropped")]
    S2[("<b>Injection payloads</b><br/>BIPIA, deepset,<br/>InjecAgent")]
    S3[("<b>MCP registry</b><br/>candidate repos<br/>(metadata only)")]
    X["<b>Exclude Model A and B data</b><br/>repo URL · commit SHA · code hash ·<br/>5-gram Jaccard ≥ 0.8 (491 rows removed)"]
    DS["<b>10,384 findings</b>, 4,744 true<br/>7,336 text (tool_poisoning)<br/>3,048 code (6 CWE threats)<br/>input: threat + evidence, no analyzer score<br/>by repo owner: 3 folds + locked test (2,315)"]
    T["<b>Fine-tune ModernBERT-base</b> (full)<br/>1 output: P(finding is true)<br/>1024-token windows, stride 768<br/>calibrated out of fold (T = 2.366)<br/>confirm ≥ 0.6109 · reject ≤ 0.5255"]
    F["<b>Final fit, then locked test once</b><br/>confirm precision: all 0.928<br/>tool_poisoning 0.992"]
    PW{{"<b>Scope test</b><br/>bug ranked above its own fix?"}}
    IN["<b>Text: 0.999 OOF / 1.000 locked</b><br/>released for tool_poisoning"]
    OUT["<b>Code: 0.668 OOF / 0.523 locked</b><br/>not released → 'uncertain'<br/>(decide_scoped)"]
    S1 & S2 & S3 --> X
    X --> DS --> T --> F --> PW
    PW -->|tool descriptions| IN
    PW -->|code| OUT
    IN --> C["<b>At scan time: Model C service :8704</b><br/>runs only on a policy-v8 REVIEW<br/>(never on PASS or FAIL)<br/>confirm-only: confirm / uncertain,<br/>stored beside the verdict (FR-5.8)"]
```

**Caption.** Figure 3: Data and training pipeline of the Verification Agent (Model C v1), and the scope it was
released for. It runs only on REVIEW and never changes the verdict. Drawn from the code at `main` @ `43e747b`.

**Files read:** `model_c_service/MODEL_CARD.md` (header table, scope, training data, independence, evaluation,
thresholds, marketplace use), `config/analyzers.json` (`model_c`: stage `triage`, `when: REVIEW`, port 8704,
`required: false`), `src/mcpsecure/ruleset.json` (Model C is not in `analyzerPins`).

**[VERIFY]:**
- **Hash (resolved, PR #12).** The released artefact hash is `sha256:1a5297a9…a00e`. The earlier
  `01023f6c…` / `78370976…` pair came from CRLF versus LF checkouts of the hashed source files, now pinned to LF
  in `.gitattributes`. The figure still shows no hash, so it does not need to change when the hash does.
- **Thresholds (resolved).** `model_c_v1/model_c_config.json` sets `t_c` (confirm) 0.6109 and `t_r` (reject)
  0.5255, matching the figure and the card. (An earlier version of this note said the card had them the other
  way round; it does not: the card's reversed pair is the *fitted* values that `reconcile_thresholds` corrected.)
- **Confirm-only (PR #12).** v1 maps `reject` to `uncertain` when serving, so the advice is confirm / uncertain
  per finding and never `approve` for the server. The node at the bottom says so.
- **Pin.** Model C is advisory, so it is deliberately absent from `analyzerPins`. If the report says it is "pinned",
  change that to "recorded in each scan record".
- Mustafa should confirm the whole figure, since he owns Model C.

---

## Figure 4. Evaluation: Models A, B and C, and the system on real servers

The mid report's Fig 7.1 covered Model B alone. Figures 4a to 4d add Models A and C and the end-to-end result. Each
chart uses the model's own locked, held-out or out-of-fold results, never scores on training data. Source:
`make_charts.py`.

### 4a. Tool-Description Classifier (Model A v1.3): recall on locked test sets at the review threshold

![Figure 4a](png/fig4a_model_a_recall.png)

**Caption.** Figure 4a: Recall of the Tool-Description Classifier on its locked test sets at the review threshold;
the last bar is the 80-item out-of-distribution set (11/53). Drawn from `model_a_service/MODEL_CARD.md` at
`main` @ `43e747b`.

### 4b. Vulnerable-Code Classifier (Model B v8.2): out-of-fold PR-AUC per class

![Figure 4b](png/fig4b_model_b_prauc.png)

**Caption.** Figure 4b: Out-of-fold PR-AUC of the Vulnerable-Code Classifier per CWE class (macro 0.773 ± 0.010);
on unseen real MCP servers it reaches 72% precision and 78% recall at review. Drawn from
`model_b_service/MODEL_CARD.md` at `main` @ `43e747b`.

### 4c. Verification Agent (Model C v1): confirm precision on the locked test

![Figure 4c](png/fig4c_model_c_precision.png)

**Caption.** Figure 4c: Confirm precision of the Verification Agent on its locked test, against the baseline of
always agreeing with the analyzer; it rejects 93.9% of the analyzers' false positives. Drawn from
`model_c_service/MODEL_CARD.md` at `main` @ `43e747b`.

### 4d. System: pipeline verdicts on real MCP servers

![Figure 4d](png/fig4d_system_real_servers.png)

**Caption.** Figure 4d: End-to-end verdicts of the full pipeline (analyzers and policy) on real MCP server
releases labelled by the GitHub Advisory Database; every bar is higher-is-better (none of the 23 popular servers was rejected, 15 went to REVIEW). The first three bars are run7 under policy-v7; the last is policy-v8. Drawn from `MODEL_B_REPORT.md` and
`src/mcpsecure/real_demo.json` at `main` @ `43e747b`.

**Files read (all of Figure 4):** `model_a_service/MODEL_CARD.md`, `model_b_service/MODEL_CARD.md`,
`model_c_service/MODEL_CARD.md`, `MODEL_B_REPORT.md` (summary table and §10), `src/mcpsecure/real_demo.json`
(17 servers, `measured`).

**Resolved (6 Dec 2026):**
- 4a: the report uses 20.8% (11 of 53, with the override rule) and says so: Table 7.1 gives "11 of 53 at review
  (8 by the model, 3 by the indicator rule)" and Figure 7.4a labels the bar "11 of 53". The model alone is 8 of 53
  (15.1%).
- 4b: different metric from the mid report's Model B figure (`diagrams/results_chart.tex`, Figure 8.1 in the final
  report), which shows held-out precision, recall and F1 on `test_mcp_new`; 4b shows out-of-fold PR-AUC per class.
  The final report keeps the mid figure for Model B (Chapter 7 refers to it) and does not use 4b, so they do not
  clash. If 4b goes on a slide, keep the "Out-of-fold PR-AUC" axis label.
- 4d: the first three bars (62/66, 25/66, 23/23) are run7, policy-v7: `run7gpu.md` was committed on 15 Oct 2026
  (`45dd5be`), when `ruleset.json` was `policy-v7`; policy-v8 arrived on 3 Dec (`2dee8d8`). The last bar (17/17)
  is policy-v8. The chart note now says so. The final report does not use 4d; Chapter 8 reports run7 as the
  Iteration-1 result.
