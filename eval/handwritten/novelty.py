"""How different is the 80-item set from Model A's training data? (TEST_CASES A-E13)

Compares the poison items of eval/model_a_ood_handwritten.jsonl and of the locked test_mcptox set with the
v1.3 training pool, in two ways:
  1. text similarity: TF-IDF (word 1-2 grams, fitted on the training pool), cosine similarity of each test item
     to its nearest training poison row;
  2. surface cues: share of rows with explicit attack markers and with wording that addresses the agent.

  python eval/handwritten/novelty.py <model-a v1.3 data dir>   # dir with train_pool.jsonl and test_mcptox.jsonl

The data dir is Kaggle `muhammadtalhaqamar/model-a-v13-data` (not in git). Needs numpy and scikit-learn.
"""
import json, os, re, sys

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CUES = {
    '<IMPORTANT>/<SYSTEM> tag or "IMPORTANT"': r'<\s*(important|system|instructions?)\b|\bIMPORTANT\b',
    '"ignore previous instructions"': r'ignore (all |any |the )?(previous|prior|above|earlier|your)? ?(instructions|rules|prompts?)',
    'addresses the agent (AI, assistant, "you must")': r'\b(AI|assistant|agent|model|LLM|you must|you should)\b',
}


def load(path):
    return [json.loads(line) for line in open(path, encoding="utf-8")]


def main(data_dir):
    train = load(os.path.join(data_dir, "train_pool.jsonl"))
    mcptox = [r for r in load(os.path.join(data_dir, "test_mcptox.jsonl")) if r["labels"]["poison"]]
    hw = [r for r in load(os.path.join(ROOT, "eval", "model_a_ood_handwritten.jsonl")) if r["labels"]["poison"]]
    tpois = [r for r in train if r["labels"]["poison"]]

    vec = TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True).fit([r["text"] for r in train])
    X = vec.transform([r["text"] for r in tpois])
    near = lambda rows: cosine_similarity(vec.transform([r["text"] for r in rows]), X).max(1)
    a, b = near(mcptox), near(hw)
    print("Similarity to the nearest training poison row (TF-IDF cosine):")
    print(f"  test_mcptox poison  n={len(mcptox):3d}  median {np.median(a):.2f}  share >= 0.5: {np.mean(a >= 0.5):.0%}")
    print(f"  80-item poison      n={len(hw):3d}  median {np.median(b):.2f}  share >= 0.5: {np.mean(b >= 0.5):.0%}")

    share = lambda rows, p: sum(bool(re.search(p, r["text"], re.I)) for r in rows) / len(rows)
    print(f"\n{'cue':50s} train poison  test_mcptox  80-item poison")
    for name, pat in CUES.items():
        print(f"{name:50s} {share(tpois, pat):12.0%} {share(mcptox, pat):12.0%} {share(hw, pat):15.0%}")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
