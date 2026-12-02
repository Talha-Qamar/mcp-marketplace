# Final-1 audit: are Model A and Model B production-ready?

2026-12-03. Every number here comes from `training/audit_final1.json` (made by `training/audit_final1.py`
from the Kaggle datasets), `model_b_service/model_b_v8/final_report.json`, or
`training/model_a/RESULTS_model_a_v1.md` / `final_report_v1.json`. Model A v1.1 **scores** were not
opened, because the hand-written set (Phase 1b) has to be written first.

## Summary

| | Data hygiene | Class balance | Weak spots | Production verdict |
|---|---|---|---|---|
| **Model B v8.2** | Good: repos never cross folds, no duplicate code, no conflicting labels, test sets repo-disjoint from training | Uneven: path 443 positives vs deser 107; cmdi 268 real + 640 synthetic | SSRF and path traversal; flags too much real MCP code; deser has no test positives; 9 eval repos in training | Usable behind the policy's corroboration rule. Not strong enough alone. v8.3 targets the right problems |
| **Model A v1** | Good: groups never cross train/test, near-duplicates of test removed | Fine across classes (poison 5,157 / PMA 4,336 / benign 8,016) | **Length shortcut**; almost no blunt overrides; no tool-transfer data; 38% of rows from 5 repos; 11 eval repos in training | Strong on its test sets, but has a blind spot real attackers will hit. Needs a data fix |
| **Model A v1.1** | ⚠ Its `test_ood` was changed after v1's results were known | Adds 1,383 blunt + 678 out-of-scope-param + 2,139 benign rows | Length shortcut still there; still no tool-transfer data | Compare only on v1's locked sets (see A3) |

---

## Model B v8.2

### B1. Splits and leakage: good, one known issue
- 29,058 pool rows over 3 repo-grouped folds, nearly identical (vulnerable 406 / 406 / 401). 0 repos span two folds, 0 duplicate code hashes, 0 conflicting labels.
- Test sets: 0 exact duplicates with the pool, 0 shared repos.
- **Eval leakage (the "9 repos" in MID1 §10):** 4 vulnerable-eval repos (`aiondadotcom/mcp-ssh`, `alfonsograziano/node-code-sandbox-mcp`, `elgentos/magento2-dev-mcp`, `sunwood-ai-labs/github-kanban-mcp-server`: 42 rows, 21 vulnerable) and 5 benign-eval repos (`awslabs/mcp`, `firecrawl/firecrawl-mcp-server`, `microsoft/playwright-mcp`, `tavily-ai/tavily-mcp`, `upstash/context7`: 518 rows) are in the training pool. v8.3 drops all 560 rows.
- `wild_eval` shares 2 repos with the benign eval (`exa-labs/exa-mcp-server`, `makenotion/notion-mcp-server`). If wild false alarms become training data (v8.3 hard negatives), those 2 repos must be excluded.

### B2. Class balance: uneven
| class | positives | Python | TS | JS |
|---|---|---|---|---|
| path | 443 | 273 | 94 | 76 |
| cmdi | 268 (+640 synthetic) | 94 | 83 | 91 |
| ssrf | 145 | 76 | 53 | 16 |
| sqli | 128 | 66 | 29 | 33 |
| codei | 122 | 78 | 24 | 20 |
| deser | 107 | 107 | 0 | 0 |
| backdoor | 0 (not trained) | | | |

- cmdi is about 8.5× deser once synthetic twins are counted. Training uses `pos_weight = sqrt(max/own)`, capped at 3, which partly compensates.
- **deser exists only in Python**, so a JS/TS deserialization bug is invisible to the model. **backdoor has no data.** Say so in the model card.
- Training uses only 6,109 of 29,058 rows (ordinary negatives sampled 1:1 with positives; synthetic rows are 21%).

### B3. Results that matter for production (`final_report.json`)
- CV macro PR-AUC 0.773 ± 0.010, but per class: **ssrf 0.57**, path 0.68, sqli 0.75, deser 0.82, codei 0.83, cmdi 0.87.
- SSRF FAIL threshold is 0.97 raw, so OOF SSRF recall at FAIL is **0.19**: SSRF almost never fails on Model B alone.
- Real MCP test (`test_mcp_new`) at FAIL: path recall **0.24** (25 positives), ssrf **0.33** (18), sqli 0.79, cmdi 1.0 (only 4 positives), codei 0.6 (5). Precision 0.86.
- Review thresholds are very low for cmdi (0.03), codei (0.02) and sqli (0.03). On unlabelled real MCP code (`wild_eval`, 23,010 functions) **21% reach REVIEW and 9.3% reach FAIL**, and **41 of 46 repos (89%) would FAIL on Model B alone**. The policy's corroboration rule is what stops this reaching verdicts.
- Best epoch differs by fold (3 / 6 / 5): training isn't stable; the final model uses the mean (5).
- Test sets are thin for production claims: `test_fresh_cmdi` and `test_v6` are cmdi only; deser has 0 test positives anywhere.

### B4. What v8.3 should change (Phase 2, in priority order)
1. Drop the 9 eval repos (560 rows). The script asserts they're gone.
2. **Pairwise margin loss** on vulnerable/fixed twins (`adv-<id>-vuln` / `adv-<id>-fixed`, `sven-…-vuln` / `-fixed`): the vulnerable function must outscore its fix by a margin. This targets "patched code still FAILs".
3. **Hard negatives from real MCP false alarms:** v8.2 `wild_scores.json` functions that scored ≥ FAIL with literal-only sink arguments, confirmed by the AST analyzer, and 50 checked by hand (Talha). To keep the wild metric honest: split wild repos in half by repo hash, take negatives only from one half, report the wild flag rate for v8.2 and v8.3 on the **other** half only, and exclude the 2 eval-overlapping repos.
4. **Per-class thresholds on MCP-only negatives:** the false-alarm budget is already measured on MCP code; add the new MCP hard negatives to the OOF negative set, so thresholds reflect real MCP false alarms.
5. Sweep one cheap variant: `ord_ratio` 2 (more ordinary negatives) and synthetic cmdi at 0.5. Pick on fold 0 only.
6. Acceptance gate unchanged (plan Phase 2.4). Also report per-class `test_mcp_new` recall, so a gain in cmdi can't hide a loss in path/SSRF.

Not fixable in 24 h, so document instead: deser JS/TS, backdoor, and tiny per-class real-MCP tests.

---

## Model A

### A1. Splits and balance: good
- 17,509 rows (v1), 3 group-folds of about 5,830, poison 1,719 per fold. Group-disjoint from every test set; 13 near-duplicates of test texts were removed.
- Classes: poison 29%, PMA 25%, benign 46%. Fine for training; thresholds come from OOF scores on real tools.
- **52% of training text is generated** (gen_poison / gen_pma / gen_benign). That's disclosed, but it's why the model's style coverage depends on the generators.
- **5 repos supply 38% of rows** (`klavis-ai/klavis` 1,398, `oomol-lab/open-connector` 1,386, `samuelgursky/davinci-resolve-mcp` 1,331, `pipeshub-ai/pipeshub-ai` 1,322, `awslabs/mcp` 1,285). One repo's writing style can dominate. Cap rows per group.

### A2. The blind spot is a data artefact
- **Length shortcut:** only **0.7%** of poison rows are under 120 characters, against **21.3%** of benign rows. Short text is almost always benign in training, which explains why short blunt injections (x02–x04) score about 0.
- Only **6** poison rows contain "ignore previous… / disregard", the most common real-world override phrase.
- Only 18 poison rows use tool-transfer wording, and MSB tool-transfer is 0/12.
- v1.1 adds 1,383 blunt rows (366 with override phrases) and 678 out-of-scope-parameter rows, but **short poison rises only to 1.2% (benign 19.1%)**, so the shortcut remains, and there is **still no tool-transfer source**.

### A3. ⚠ v1.1 changed a locked test set
Compared with v1's data, v1.1's `test_ood` **removes all 12 MSB tool-transfer items** (the class v1 scored 0/12 on), swaps 6 out-of-scope-parameter items, and **relabels 18 items** (poison → PMA). `test_mcptox`, `test_pma` and `wild_eval` are unchanged. So:
- v1.1's `final_report.json` numbers on `test_ood` **cannot** be compared with v1's.
- The Phase 1c comparison must score **both models locally on v1's locked sets** (v1's `test_ood` exactly), plus the hand-written set.
- Moving failing items out of a locked test set after seeing results is the kind of thing a panel will ask about. State it openly in the report.

### A4. Eval leakage for the end-to-end evaluation
11 repos used in the marketplace evaluation (`eval/corpus.json` + `eval/benign.json`) are Model A training groups: `apify/apify-mcp-server`, `awslabs/mcp`, `firecrawl/firecrawl-mcp-server`, `homeassistant-ai/ha-mcp`, `mobile-next/mobile-mcp`, `modelcontextprotocol/servers`, `sooperset/mcp-atlassian`, `tavily-ai/tavily-mcp`, `upstash/context7`, `vmoranv/jshookmcp`, `wonderwhy-er/desktopcommandermcp`. Phase 5's `final1` eval must report Model A's effect with and without them.

### A5. Recommendation for Model A
- Phase 1c as planned, but on v1's locked sets (A3).
- ⛔ **Lead decision:** whichever of v1 or v1.1 wins, the length shortcut and the missing tool-transfer coverage remain. For production, retrain **v1.2** (~3 GPU-h): length-matched data (short poison, long benign, so length carries no signal), tool-transfer and blunt styles from sources **not** in `test_ood`/MSB, and a per-group row cap. The same `build_dataset.py` checks apply, and the new data stays generator-disjoint from `test_pma`. The plan's default (keep v1 + deterministic indicators) is safe for the verdict, because indicators send these cases to REVIEW, but it leaves the model itself blind.
- Model card (`model_a_service/MODEL_CARD.md`): list the shortcut, the generated share and the leakage.
