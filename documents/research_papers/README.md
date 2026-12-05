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
| 3 | Yi et al. (2023), *Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models* (BIPIA) — [arXiv:2312.14197](https://arxiv.org/abs/2312.14197), KDD '25 | The threat model. First benchmark for indirect prompt injection; establishes that the injected instruction arrives through content the model reads rather than through the user turn, which is exactly the `tool_poisoning` case. Cite for why the task is defined as "is this description carrying an injected instruction" | `bipia-yi-2023-arXiv2312.14197.pdf` |
| 4 | Zhan, Liang, Ying & Kang (2024), *InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents* — [arXiv:2403.02691](https://arxiv.org/abs/2403.02691), Findings of ACL 2024 | The closest published setting to MCP: injections delivered through **tool** descriptions and tool output to an agent. 1,054 cases over 17 user tools and 62 attacker tools. Cite for the tool-poisoning threat being a real, measured attack surface rather than a hypothetical one | `injecagent-zhan-2024-arXiv2403.02691.pdf` |
| 5 | `deepset/prompt-injections` — [huggingface.co/datasets/deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | A **dataset, not a paper** — listed here because the licence and provenance belong in the same place as the rest. Its licence and whether any row reaches Model C's corpus are recorded in `training/model_c/DATASET_REPORT.md` §3 (Form 13), which is the authority; this row is a pointer | `deepset-prompt-injections-datasetcard.pdf` |

Rows 1–4 are published work. Row 5 is a dataset card. The arXiv identifiers above were checked
against arxiv.org on 2026-12-05 rather than written from memory, but confirm the author list on
download anyway — a bibliography is one of the few places where a plausible-looking wrong number
costs marks.

## Models A and B

Their owners add their own rows. Nothing here is specific to Model C's folder structure, so the
table can simply grow a section each.
