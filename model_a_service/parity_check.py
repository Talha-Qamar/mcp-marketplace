#!/usr/bin/env python3
"""
Check that this machine scores exactly like the Kaggle run that produced the model.

  python parity_check.py [parity/<version>.jsonl] [--model-dir DIR]

The fixture (written by release.py) holds, for a fixed sample of the locked test sets, the text
and the raw scores Kaggle recorded in test_predictions.json. Every local raw score must be within
TOL of the Kaggle score; the last line printed is PASS or FAIL. Differences above TOL mean a
different transformers / tokenizer version or corrupted weights: do not serve that model.
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
TOL = 1e-3


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("fixture", nargs="?")
    ap.add_argument("--model-dir")
    a = ap.parse_args()
    import model_a
    m = model_a.ModelA(a.model_dir) if a.model_dir else model_a.ModelA()
    fx = Path(a.fixture) if a.fixture else HERE / "parity" / f"{m.version}.jsonl"
    rows = [json.loads(l) for l in fx.read_text().splitlines() if l.strip()]
    worst, bad = 0.0, []
    for b in range(0, len(rows), 32):
        chunk = rows[b:b + 32]
        got = m.score_texts([r["text"] for r in chunk])
        for r, g in zip(chunk, got):
            d = max(abs(g["raw"][c] - r["raw"][j]) for j, c in enumerate(m.classes))
            worst = max(worst, d)
            if d > TOL:
                bad.append((r["id"], r["set"], round(d, 5)))
    print(f"model {m.version} sha256:{m.hash[:16]}…  fixture {fx.name}: {len(rows)} texts, "
          f"max |local - kaggle| = {worst:.2e} (tolerance {TOL})")
    for x in bad[:10]:
        print("  mismatch", x)
    print("PASS" if not bad else f"FAIL ({len(bad)} texts outside tolerance)")
    sys.exit(0 if not bad else 1)


if __name__ == "__main__":
    main()
