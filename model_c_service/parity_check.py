#!/usr/bin/env python3
"""
Check that this machine scores exactly like the Kaggle run that produced the model.

  python parity_check.py [parity/<version>.jsonl] [--model-dir DIR]

The fixture (written by release.py) holds, for a fixed sample of the locked test sets, the prepared
input text and the calibrated probability Kaggle recorded in test_predictions.json. Every local
probability must be within TOL of the Kaggle one; the last line printed is PASS or FAIL.

A difference above TOL means a different transformers/tokenizer version, a different device policy,
or corrupted weights. Do not serve that model: the thresholds t_c and t_r were fitted on the Kaggle
scores, so a drift here silently moves every confirm/reject boundary.

The fixture stores the *prepared* text, so this checks the model, not textprep. That the dataset
builder and the service build the same string from a (finding, bundle) pair is pinned separately by
tests/test_textprep.py, which both sides import.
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
    import model_c
    m = model_c.ModelC(a.model_dir) if a.model_dir else model_c.ModelC()
    fx = Path(a.fixture) if a.fixture else HERE / "parity" / f"{m.version}.jsonl"
    if not fx.exists():
        sys.exit(f"no parity fixture at {fx}: run release.py first")
    rows = [json.loads(line) for line in fx.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not rows:
        sys.exit(f"parity fixture {fx} is empty")

    worst, bad = 0.0, []
    for b in range(0, len(rows), 32):
        chunk = rows[b:b + 32]
        got = m.score([r["text"] for r in chunk])
        for r, p in zip(chunk, got):
            d = abs(p - r["p"])
            worst = max(worst, d)
            if d > TOL:
                bad.append((r["id"], r.get("set"), round(d, 6)))

    # A drift below TOL can still flip a decision if a score sits exactly on a threshold.
    flipped = []
    for b in range(0, len(rows), 32):
        chunk = rows[b:b + 32]
        for r, p in zip(chunk, m.score([r["text"] for r in chunk])):
            here = model_c.decide_finding(p, m.cfg["t_c"], m.cfg["t_r"])
            there = model_c.decide_finding(r["p"], m.cfg["t_c"], m.cfg["t_r"])
            if here != there:
                flipped.append((r["id"], there, here))

    print(f"model {m.version} sha256:{m.hash[:16]}…  fixture {fx.name}: {len(rows)} texts, "
          f"max |local - kaggle| = {worst:.2e} (tolerance {TOL})")
    for x in bad[:10]:
        print("  mismatch", x)
    for x in flipped[:10]:
        print("  decision flipped", x)
    ok = not bad and not flipped
    print("PASS" if ok else
          f"FAIL ({len(bad)} outside tolerance, {len(flipped)} decision(s) flipped)")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
