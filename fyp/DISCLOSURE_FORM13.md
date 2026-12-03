# Form 13: External Tool / API / GenAI Disclosure Sheet (MCP Secure)

Update this before every evaluation. Categories follow handbook C.14: Support / Core-assist / Core-replacement.
DRAFT started by Talha's Claude Code session. Each owner checks their rows and adds missing ones.

| Tool / API / model / data | Used in | Category | Our contribution beyond it | Validation / risk control |
|---|---|---|---|---|
| Claude Code (Anthropic) | Training data builders, Kaggle kernels, audits, handoff briefs, parts of services and tests (see `AI_USAGE_LOG.md`) | Core-assist (dev tool, L2–L3) | Owners set the requirements, made every ⛔ decision, and reviewed and merged the diffs | Unit/conformance tests, smoke runs, locked-set checks; owner review |
| Antigravity (Google) | Model A v1.2 build changes, smoke tests, Kaggle uploads (Final-1) | Core-assist (dev tool, L2) | Same as above | Same as above; Claude re-checked its uploads byte for byte |
| `microsoft/deberta-v3-base` | Model A backbone | Core-assist | Data pipeline, two-head fine-tune, calibration, policy rules, service | Locked tests, parity check, OOD and hand-written sets |
| `microsoft/unixcoder-base` + LoRA (PEFT) | Model B backbone | Core-assist | Data (advisories, twins, hard negatives), multi-label training, thresholds, corroboration rule | Repo-disjoint folds, locked tests, wild-repo false-alarm rate |
| `answerdotai/ModernBERT-base` | Model C backbone | Core-assist | Finding-triage task, data, calibration, decision rule | Locked test, bias checks (Mustafa) |
| Public datasets (MCPTox, MSB, Lakera gandalf/mosscap, NVIDIA Nemotron IPI, MCP tool-poisoning sets, MCP tool catalogs, GitHub advisories) | Training/eval data for A and B | Core-assist (data) | Selection, dedupe, group-disjoint splits, labelling rules | Licences in `training/DATASET_SOURCES_final1.md`; overlap checks |
| Kaggle (T4 GPU), Hugging Face Hub | Training compute, model/data download | Support | n/a | Pinned versions and sha256 hashes |
| Node.js, Express, Python, PyTorch, transformers, Playwright, tree-sitter etc. | Platform and services | Support | n/a | Licences in `package.json` / `requirements.txt` |

Student declaration: we confirm this disclosure is accurate to the best of our knowledge.

| Member | Signature | Date |
|---|---|---|
| Talha | | |
| Mustafa | | |
| Muhammad | | |
