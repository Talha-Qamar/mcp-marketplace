#!/usr/bin/env python3
"""
Install a trained Model C into the service.

  python release.py <kaggle-output-dir> <dataset-dir> [--name model_c_v1] [--pin]

  1. copies the model folder (<kaggle-output-dir>/<name>/) into model_c_service/<name>/
     (files already there with identical bytes are skipped, so re-running is cheap);
  2. writes parity/<version>.jsonl: a fixed sample of PER_SET examples per locked test set with
     the prepared text and the calibrated probability the training run recorded
     (test_predictions.json), and runs parity_check.py on it -- local CPU scores must match the
     training run within 1e-3 and no decision may flip, otherwise nothing is released. Only
     threats in model_c.SUPPORTED_THREATS are sampled; see the comment at the sampling step for
     why. **Code scoring therefore has no parity fixture.** A CPU/GPU drift there could not change
     a decision, because an out-of-scope decision is forced to `uncertain` whatever it scores, but
     it would not be caught either, and MODEL_CARD.md says so rather than leaving it implied;
  3. prints the model hash, and with --pin writes it to analyzerPins.model_c in the ruleset.

**--pin is off by default and that is deliberate.** Model C is advisory: it never gates a verdict,
so its pin is a record, not a safety check, and `ruleset.json` belongs to Phase 4 (Muhammad) per
handoff/FINAL1_PLAN.md. Releasing on this branch should print the hash and leave the ruleset alone;
Phase 4 writes it in with the launcher and the policy changes.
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
sys.path.insert(0, str(HERE))
PER_SET = 60


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("kaggle_dir")
    ap.add_argument("dataset_dir", help="the dataset the model was evaluated on (holds test_*.jsonl)")
    ap.add_argument("--name", default="model_c_v1")
    ap.add_argument("--pin", action="store_true",
                    help="also write analyzerPins.model_c (Phase 4 owns the ruleset; off by default)")
    ap.add_argument("--ruleset", default=str(HERE.parent / "src" / "mcpsecure" / "ruleset.json"))
    a = ap.parse_args()
    src, ds, dst = Path(a.kaggle_dir), Path(a.dataset_dir), HERE / a.name

    if dst.resolve() != (src / a.name).resolve():
        dst.mkdir(exist_ok=True)
        for f in sorted((src / a.name).iterdir()):
            if f.is_file() and (not (dst / f.name).exists() or not filecmp.cmp(f, dst / f.name, shallow=False)):
                shutil.copy2(f, dst / f.name)
    print("model files ->", dst)

    import textprep
    problems = textprep.validate_config(json.loads((dst / textprep.CONFIG_NAME).read_text(encoding="utf-8")))
    if problems:
        sys.exit(f"{dst / textprep.CONFIG_NAME} is malformed: " + "; ".join(problems))

    # Parity fixture: a deterministic sample per locked test set, chosen by hash so the same rows
    # are picked on every machine and every re-release.
    import model_c
    preds = json.loads((src / "test_predictions.json").read_text(encoding="utf-8"))
    fixture = []
    for split, items in sorted(preds.items()):
        path = ds / f"{split}.jsonl"
        if not path.exists():
            print(f"  skipping {split}: no {path.name} in {ds}")
            continue
        texts = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                texts[row["id"]] = row["text"]
        # Only threats the model actually answers on. Two reasons, and the second is the one that
        # would otherwise be discovered by a reviewer rather than decided here.
        #
        # The fixture should cover what is served. An out-of-scope row's decision is forced to
        # `uncertain` whatever it scores, so the half of parity_check that watches for a decision
        # crossing t_c or t_r is vacuous for it -- only the raw tolerance still applies.
        #
        # And this file is committed, unlike `data/`. A hash-sampled 60 drew 28 code rows last
        # time: 45 KB of third-party source from advisory repositories, redistributed in git. The
        # licences are permissive by construction (83 repositories were dropped on licence alone),
        # so it would not be a violation, but DATASET_REPORT.md section 5 keeps `data/` out of git
        # for exactly this reason and a fixture is a poor place to make an exception. Filtering
        # first rather than after also means a full PER_SET of in-scope rows instead of whatever
        # fraction of 60 survives.
        eligible = [x for x in items if model_c.in_scope(x.get("threat"))]
        if not eligible:
            print(f"  skipping {split}: no rows in scope ({', '.join(sorted(model_c.SUPPORTED_THREATS))})")
            continue
        pick = sorted(eligible, key=lambda x: hashlib.sha256(("parity:" + x["id"]).encode()).hexdigest())[:PER_SET]
        missing = [x["id"] for x in pick if x["id"] not in texts]
        if missing:
            sys.exit(f"{split}: {len(missing)} predicted id(s) are not in {path.name}, e.g. {missing[0]}")
        print(f"  {split}: {len(pick)} of {len(eligible)} in-scope rows "
              f"({len(items) - len(eligible)} out-of-scope rows not sampled)")
        fixture += [dict(id=x["id"], set=split, text=texts[x["id"]], p=float(x["p"])) for x in pick]
    if not fixture:
        sys.exit("no parity rows built: check that test_predictions.json and the dataset line up")

    m = model_c.ModelC(dst)
    (HERE / "parity").mkdir(exist_ok=True)
    fx = HERE / "parity" / f"{m.version}.jsonl"
    fx.write_text("".join(json.dumps(r, ensure_ascii=False) + "\n" for r in fixture), encoding="utf-8")
    print(f"parity fixture: {len(fixture)} texts -> {fx}")

    r = subprocess.run([sys.executable, str(HERE / "parity_check.py"), str(fx), "--model-dir", str(dst)],
                       capture_output=True, text=True)
    out = r.stdout.strip()
    print("\n".join(out.splitlines()[-4:]) if out else r.stderr[-2000:])
    if r.returncode != 0 or not out.endswith("PASS"):
        sys.exit("parity check failed: not releasing")

    st = m.self_test()
    if not st["ok"]:
        sys.exit(f"self-test failed: {st}")

    weights = dst / "model.safetensors"
    print(f"\nmodel_c {m.version}")
    print(f"  artifact_hash  sha256:{m.hash}")
    if weights.exists():
        print(f"  model.safetensors sha256:{hashlib.sha256(weights.read_bytes()).hexdigest()}")
    print("  record both in model_c_service/README.md (Weights) and STATUS.md")

    if a.pin:
        rs_path = Path(a.ruleset)
        rs = json.loads(rs_path.read_text(encoding="utf-8"))
        rs.setdefault("analyzerPins", {})["model_c"] = "sha256:" + m.hash
        rs_path.write_text(json.dumps(rs, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"  pinned analyzerPins.model_c -> {rs_path}")
    else:
        print("  (not pinned: pass --pin, or let Phase 4 add analyzerPins.model_c)")
    if a.name != "model_c_v1":
        print(f"  serve it with MODEL_C_DIR={dst}")


if __name__ == "__main__":
    main()
