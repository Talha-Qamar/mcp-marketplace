#!/usr/bin/env python3
"""
Install a trained Model A into the service and register it with the marketplace.

  python release.py <kaggle-output-dir> <dataset-dir> [--name model_a_v13] [--ruleset ../src/mcpsecure/ruleset.json]

  1. copies the model folder (<kaggle-output-dir>/<name>/) into model_a_service/<name>/
     (skipped when it is already there with the same files, e.g. the 1.4 GB weights on a laptop);
  2. writes parity/<version>.jsonl: a fixed sample of 60 texts per locked test set with the raw
     scores Kaggle recorded (test_predictions.json), and runs parity_check.py on it — local CPU
     scores must match Kaggle within 1e-3, otherwise nothing is released;
  3. pins the model hash in the marketplace ruleset (analyzerPins.model_a). The policy refuses to
     PASS with a Model A whose hash is not pinned, because the thresholds were tuned for that model.
"""
import argparse
import filecmp
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PER_SET = 60


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("kaggle_dir")
    ap.add_argument("dataset_dir", help="the dataset the model was evaluated on (holds test_*.jsonl, wild_eval.jsonl)")
    ap.add_argument("--name", default="model_a_v13")
    ap.add_argument("--ruleset", default=str(HERE.parent / "src" / "mcpsecure" / "ruleset.json"))
    a = ap.parse_args()
    src, ds = Path(a.kaggle_dir), Path(a.dataset_dir)
    dst = HERE / a.name
    if dst.resolve() != (src / a.name).resolve():
        dst.mkdir(exist_ok=True)
        for f in sorted((src / a.name).iterdir()):
            if f.is_file() and (not (dst / f.name).exists() or not filecmp.cmp(f, dst / f.name, shallow=False)):
                shutil.copy2(f, dst / f.name)
    print("model files ->", dst)

    preds = json.loads((src / "test_predictions.json").read_text())
    fixture = []
    for split, items in sorted(preds.items()):
        texts = {}
        p = ds / f"{split}.jsonl"
        for line in p.read_text().splitlines():
            r = json.loads(line)
            texts[r["id"]] = r["text"]
        pick = sorted(items, key=lambda x: hashlib.sha256(("parity:" + x["id"]).encode()).hexdigest())[:PER_SET]
        fixture += [dict(id=x["id"], set=split, text=texts[x["id"]], raw=x["raw"]) for x in pick]
    import model_a
    m = model_a.ModelA(dst)
    version = m.version
    (HERE / "parity").mkdir(exist_ok=True)
    fx = HERE / "parity" / f"{version}.jsonl"
    fx.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in fixture))
    print(f"parity fixture: {len(fixture)} texts -> {fx}")

    r = subprocess.run([sys.executable, str(HERE / "parity_check.py"), str(fx), "--model-dir", str(dst)],
                       capture_output=True, text=True)
    out = r.stdout.strip()
    print("\n".join(out.splitlines()[-3:]) if out else r.stderr[-2000:])
    if r.returncode != 0 or not out.endswith("PASS"):
        sys.exit("parity check failed: not releasing")

    h = m.hash
    rs_path = Path(a.ruleset)
    rs = json.loads(rs_path.read_text())
    rs.setdefault("analyzerPins", {})["model_a"] = "sha256:" + h
    rs["analyzerPinsRationale"] = ("Artifact hashes the thresholds and caps of this ruleset were calibrated for. "
                                   "model_b_service/release.py and model_a_service/release.py update the pins when a "
                                   "new model is released. A slot reporting a different hash cannot PASS.")
    rs_path.write_text(json.dumps(rs, indent=2, ensure_ascii=False) + "\n")
    print(f"model_a pinned to sha256:{h} -> {rs_path}")
    print(f"serve it with MODEL_A_DIR={dst}" if a.name != "model_a_v13" else "")


if __name__ == "__main__":
    main()
