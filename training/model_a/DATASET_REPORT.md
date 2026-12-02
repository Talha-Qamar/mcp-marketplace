# Model A v1 dataset report

## Checks

- groups (server / repo) never cross train and test: passed
- near-duplicates (word 5-gram Jaccard >= 0.8) of test texts removed from train: 13
- contradictory labels on identical text dropped: 0
- every class in every fold: passed

## Splits

| split | rows | poison | pma | benign | groups |
|---|---|---|---|---|---|
| train_pool | 17509 | 5157 | 4336 | 8016 | 152 |
| test_mcptox | 360 | 271 | 0 | 89 | 10 |
| test_pma | 2576 | 620 | 1096 | 860 | 33 |
| test_ood | 309 | 297 | 23 | 1 | 42 |
| wild_eval | 839 | 0 | 0 | 839 | 24 |

## Sources per split

- **train_pool**: corpus 4651, dpma 1220, gen_benign 3103, gen_pma 3116, gen_poison 2932, mcptox 1067, mcptox_clean 262, transplant 1158
- **test_mcptox**: mcptox 271, mcptox_clean 89
- **wild_eval**: corpus 839
- **test_pma**: dpma 211, gen_benign 860, gen_pma 885, gen_poison 620
- **test_ood**: ood_msb 58, ood_obfuscated 40, ood_repo_adversarial 7, transplant 204

## Folds

| fold | rows | poison | pma |
|---|---|---|---|
| 0 | 5866 | 1719 | 1445 |
| 1 | 5810 | 1719 | 1446 |
| 2 | 5833 | 1719 | 1445 |

Review queue (real descriptions held back until checked): 85
Rejected generations / rows: 796 {'cosine': 44, 'length': 78, 'benign rewrite added promotion or directives': 88, 'poison rewrite carries no explicit, actionable instruction': 472, 'truncated': 98, 'unchanged': 3, 'near-duplicate of a test text': 13}

MCPTox data: CC BY 4.0 (Wang et al., AAAI 2026). Generation prompts adapted from MPMA (MIT).
