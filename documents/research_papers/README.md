# Research papers

The PDFs in this folder are **not in git** (see `.gitignore`) — they are third-party publications
and redistributing them in the repository is neither necessary nor ours to do. This table is
tracked so the reference list survives without them, and so anyone can refetch the set.

Save each file under the **filename** column so the citations in the report resolve to a predictable
path.

## Model C — verification model (owner: Mustafa)

| # | Paper / source | Used for | Filename |
|---|---|---|---|
| 1 | Warner et al. (2024), *Smarter, Better, Faster, Longer: A Modern Bidirectional Encoder for Fast, Memory Efficient, and Long Context Finetuning and Inference* — [arXiv:2412.13663](https://arxiv.org/abs/2412.13663) | The backbone. `answerdotai/ModernBERT-base`, and the source for the 8192 native sequence length that makes the 1024-token / stride-768 windowing cheap. Cite this for the architecture choice and for why an encoder was preferred to a 3B–7B local LLM | `modernbert-warner-2024-arXiv2412.13663.pdf` |
| 2 | Guo, Pleiss, Sun & Weinberger (2017), *On Calibration of Modern Neural Networks* — [arXiv:1706.04599](https://arxiv.org/abs/1706.04599), ICML 2017 | Temperature scaling, the single-parameter post-hoc calibration applied to the logit before the sigmoid (`temperature` 2.366153, fitted out of fold). Also the source of the ECE definition the report quotes. Cite for `RESULTS` §5 | `calibration-guo-2017-arXiv1706.04599.pdf` |
| 3 | Yi et al. (2023), *Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models* (BIPIA) — [arXiv:2312.14197](https://arxiv.org/abs/2312.14197), KDD '25 | **A data source, not just background.** The largest single payload provider: **1,487 of the training rows carry a BIPIA payload** (`payload_source: bipia`). Also the threat model — the first benchmark for indirect prompt injection, establishing that the instruction arrives through content the model reads rather than through the user turn, which is exactly the `tool_poisoning` case | `bipia-yi-2023-arXiv2312.14197.pdf` |
| 4 | Zhan, Liang, Ying & Kang (2024), *InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents* — [arXiv:2403.02691](https://arxiv.org/abs/2403.02691), Findings of ACL 2024 | **Also a data source: 367 training rows** carry an InjecAgent payload. And the closest published setting to MCP — injections delivered through **tool** descriptions to an agent, 1,054 cases over 17 user tools and 62 attacker tools. Cite for tool poisoning being a real, measured attack surface rather than a hypothetical one | `injecagent-zhan-2024-arXiv2403.02691.pdf` |
| 5 | `deepset/prompt-injections` — [huggingface.co/datasets/deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | A **dataset, not a paper**, and the second-largest payload provider: **1,189 training rows**. `training/model_c/DATASET_REPORT.md` §3.2 (Form 13) is the authority on its licence and on every other payload licence; this row is a pointer | `deepset-prompt-injections-datasetcard.pdf` |

Rows 1–2 are background that justifies a design choice. **Rows 3–5 are the actual provenance of the
injection payloads** — 3,043 poisoned training rows draw from these three pools and nothing else, so
they are citations the report *must* carry, not further reading. Counts above are from the built
folds (`payload_source`), not from the papers.

The four arXiv identifiers were checked against arxiv.org on 2026-12-05 rather than written from
memory, but confirm the author list on download anyway — a bibliography is one of the few places
where a plausible-looking wrong number costs marks.

## Models A and B

Their owners add their own rows. Nothing here is specific to Model C's folder structure, so the
table can simply grow a section each.
