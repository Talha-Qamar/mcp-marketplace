#!/usr/bin/env python3
"""Vulnerable versus its own fix: the bias check FINAL1_PLAN 3c puts first.

  python pairwise_check.py --run <dir holding test_predictions.json and oof_scores.json>

Needs no model and no GPU: it reads the frozen outputs of the training run and the dataset, so it
is reproducible from the repo alone.

Why this check and not the headline metrics. A confirm precision is computed over a pool of rows,
and a pool mixes populations. The dataset pairs a vulnerable function with the commit that fixed
it, so within a pair everything is held constant except the vulnerability itself. If the model
scores the fix as high as the bug, it has not learned the task however good the pooled number
looks -- and a pooled number can look good for the wrong reason, which is the failure
`fyp/ownership/mustafa.md` section 3 says to watch for first.

The last block is the one that explains the rest: paired fixes and unpaired benign rows are both
label 0, so if the model scores them differently it is separating populations rather than judging
code.
"""
import argparse
import collections
import json
import math
from pathlib import Path

HERE = Path(__file__).resolve().parent
NL = chr(10)


def sigmoid(z, t):
    return 1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, z / t))))


def read_jsonl(path):
    return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]


def pairs_of(rows, scored):
    by = collections.defaultdict(list)
    for r in rows:
        if r.get("pair_id") and r["id"] in scored:
            by[r["pair_id"]].append(r)
    out = []
    for g in by.values():
        v = [r for r in g if r["label"] == 1]
        f = [r for r in g if r["label"] == 0]
        if len(v) == 1 and len(f) == 1:
            out.append((v[0], f[0]))
    return out


def block(sel, scored):
    if not sel:
        return None
    win = sum(1 for v, f in sel if scored[v["id"]] > scored[f["id"]])
    close = sum(1 for v, f in sel if abs(scored[v["id"]] - scored[f["id"]]) < 0.05)
    n = len(sel)
    q = win / n
    return {"pairs": n, "ranks_vuln_above_fix": round(q, 4),
            "ci95": round(1.96 * math.sqrt(q * (1 - q) / n), 4),
            "mean_p_vulnerable": round(sum(scored[v["id"]] for v, f in sel) / n, 4),
            "mean_p_fix": round(sum(scored[f["id"]] for v, f in sel) / n, 4),
            "share_within_0_05": round(close / n, 4)}


def analyse(name, rows, scored, report):
    sel = pairs_of(rows, scored)
    out = {"all": block(sel, scored)}
    print("== %s: %d pairs ==" % (name, len(sel)))
    for key in ("kind", "threat", "language"):
        sub = {}
        for val in sorted({v.get(key) for v, f in sel if v.get(key)}):
            b = block([p for p in sel if p[0].get(key) == val], scored)
            if b:
                sub[val] = b
        out["by_" + key] = sub
    for label, b in [("ALL", out["all"])] + sorted(out["by_kind"].items()):
        print("   %-10s pairs=%5d  vuln>fix=%.3f +/-%.3f  mean p %.3f vs %.3f  within 0.05: %.3f"
              % (label, b["pairs"], b["ranks_vuln_above_fix"], b["ci95"],
                 b["mean_p_vulnerable"], b["mean_p_fix"], b["share_within_0_05"]))
    # the confound: paired fixes and unpaired benign rows are both label 0
    paired = {f["id"] for v, f in sel if v.get("kind") == "code"}
    neg = [r for r in rows if r["kind"] == "code" and r["label"] == 0 and r["id"] in scored]
    pf = [r for r in neg if r["id"] in paired]
    up = [r for r in neg if r["id"] not in paired]
    if pf and up:
        out["code_label0_population_split"] = {
            "paired_fixes": {"n": len(pf),
                             "mean_p": round(sum(scored[r["id"]] for r in pf) / len(pf), 4)},
            "unpaired_benign": {"n": len(up),
                                "mean_p": round(sum(scored[r["id"]] for r in up) / len(up), 4)},
            "note": ("both are label 0. A gap here is population separation, not a judgement "
                     "about the code, and it inflates every pooled code metric.")}
        c = out["code_label0_population_split"]
        print("   code label-0 rows: paired fixes mean p %.3f (n=%d) vs unpaired benign %.3f (n=%d)"
              % (c["paired_fixes"]["mean_p"], c["paired_fixes"]["n"],
                 c["unpaired_benign"]["mean_p"], c["unpaired_benign"]["n"]))
    report[name] = out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split(NL)[0])
    ap.add_argument("--run", required=True, help="holds test_predictions.json and oof_scores.json")
    ap.add_argument("--data", default=str(HERE / "data"))
    ap.add_argument("--out", default=str(HERE / "pairwise_report.json"))
    a = ap.parse_args()
    run, data = Path(a.run), Path(a.data)
    cfg = json.loads((run / "model_c_config.json").read_text(encoding="utf-8"))
    T = cfg["temperature"]
    report = {"model": cfg["version"], "temperature": T, "t_c": cfg["t_c"], "t_r": cfg["t_r"]}

    preds = json.loads((run / "test_predictions.json").read_text(encoding="utf-8"))
    for split, items in sorted(preds.items()):
        analyse("locked_" + split, read_jsonl(data / (split + ".jsonl")),
                {r["id"]: r["p"] for r in items}, report)

    oof_path = run / "oof_scores.json"
    if oof_path.is_file():
        oof = json.loads(oof_path.read_text(encoding="utf-8"))
        folds = [r for k in range(3) for r in read_jsonl(data / ("fold%d.jsonl" % k))]
        analyse("out_of_fold", folds, {r["id"]: sigmoid(r["logit"], T) for r in oof}, report)

    Path(a.out).write_text(json.dumps(report, indent=1) + NL, encoding="utf-8")
    print("wrote %s" % a.out)


if __name__ == "__main__":
    main()
