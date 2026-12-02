"""Model A baselines on the same splits (handbook: a model needs a baseline to be judged against).

usage: python -I baselines.py <dataset dir> <marketplace repo> <out.json>

  regex_standin  the marketplace's current text stand-in (analyzers/builtin/text_heuristic.js),
                 run through node on each text unit: what the scanner does today without Model A
  tfidf_lr       word + char n-gram TF-IDF, one logistic regression per class; thresholds chosen
                 on the training pool by 3-fold grouped CV (same rule family as Model A), then
                 applied once to each locked set

Reported per locked set: per-class precision / recall / F1 / PR-AUC, real-benign flag rate.
"""
import json
import os
import subprocess
import sys

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score
from scipy.sparse import hstack

DATA, MARKET, OUT = sys.argv[1:4]
MARKET = os.path.abspath(MARKET)
CLASSES = ["poison", "pma"]
LOCKED = ["test_mcptox", "test_pma", "test_ood", "wild_eval"]


def load(n):
    p = os.path.join(DATA, f"{n}.jsonl")
    return [json.loads(l) for l in open(p)] if os.path.exists(p) else []


def Y(rows):
    return np.array([[r["labels"][c] for c in CLASSES] for r in rows])


def report(rows, S, thr):
    y = Y(rows)
    out = {"n": len(rows)}
    for j, c in enumerate(CLASSES):
        yv, p = y[:, j] == 1, S[:, j] >= thr[c]
        tp, fp, fn = int((p & yv).sum()), int((p & ~yv).sum()), int((~p & yv).sum())
        pr, rc = tp / max(1, tp + fp), tp / max(1, tp + fn)
        d = dict(n_pos=int(yv.sum()), tp=tp, fp=fp, fn=fn, precision=round(pr, 4), recall=round(rc, 4),
                 f1=round(2 * pr * rc / max(1e-9, pr + rc), 4))
        if 0 < yv.sum() < len(yv):
            d["pr_auc"] = round(float(average_precision_score(yv, S[:, j])), 4)
        out[c] = d
    rb = [i for i, r in enumerate(rows) if not any(r["labels"].values()) and r["source"] in ("corpus", "mcptox_clean")]
    if rb:
        out["real_benign_flag_rate"] = round(float(np.mean((S[rb] >= [thr[c] for c in CLASSES]).any(1))), 4)
    return out


res = {}
pool = load("train_pool")

# --- regex stand-in (node) ---------------------------------------------------------------
js = r"""
const h = require(process.argv[1] + '/src/mcpsecure/analyzers/builtin/text_heuristic.js');
const fn = h.scoreText || h.score || h.analyzeText;
let buf=''; process.stdin.on('data',d=>buf+=d).on('end',()=>{
  const texts = JSON.parse(buf); const out=[];
  for (const t of texts) {
    let r; try { r = fn ? fn(t) : null; } catch(e) { r = null; }
    out.push(r);
  }
  process.stdout.write(JSON.stringify(out));
});
"""
probe = subprocess.run(["node", "-e", "const h=require(process.argv[1]+'/src/mcpsecure/analyzers/builtin/text_heuristic.js');console.log(Object.keys(h).join(','))", MARKET],
                       capture_output=True, text=True)
res["regex_standin_exports"] = probe.stdout.strip()


def regex_scores(rows):
    """Run the stand-in analyzer on a one-tool bundle per row; score per class = max finding score."""
    js2 = r"""
const path=require('path'); const m=require(path.join(process.argv[1],'src/mcpsecure/analyzers/builtin/text_heuristic.js'));
const run = m.analyze || m.run || (m.default && m.default.analyze);
let buf=''; process.stdin.on('data',d=>buf+=d).on('end',async()=>{
  const texts=JSON.parse(buf); const out=[];
  for (const t of texts) {
    const i=t.indexOf(': '); const name=t.slice(0,i); const rest=t.slice(i+2);
    const lines=rest.split('\n'); const props={}; lines.slice(1).forEach((d,k)=>props['p'+k]={description:d});
    const bundle={server:{name:'s',description:''},tools:[{tool_id:'t1',name,description:lines[0],description_resolved:true,input_schema:{properties:props},file:'x',handler:{start_line:1}}],files:[]};
    let r; try { r = await run(bundle, {}); } catch(e) { r = {findings:[]}; }
    const s={tool_poisoning:0,preference_manipulation:0};
    for (const f of (r&&r.findings)||[]) if (f.threat in s) s[f.threat]=Math.max(s[f.threat], f.score||0);
    out.push([s.tool_poisoning, s.preference_manipulation]);
  }
  process.stdout.write(JSON.stringify(out));
});"""
    p = subprocess.run(["node", "-e", js2, MARKET], input=json.dumps([r["text"] for r in rows]), capture_output=True, text=True, timeout=600)
    if p.returncode != 0:
        raise RuntimeError(p.stderr[:500])
    return np.array(json.loads(p.stdout), dtype=float)


try:
    res["regex_standin"] = {}
    for n in LOCKED:
        rows = load(n)
        if rows:
            S = regex_scores(rows)
            res["regex_standin"][n] = report(rows, S, {"poison": 0.01, "pma": 0.01})  # any pattern match = flagged
except Exception as e:  # keep going: the TF-IDF baseline does not depend on it
    res["regex_standin_error"] = str(e)

# --- TF-IDF + LR --------------------------------------------------------------------------
def feats(fit_rows):
    w = TfidfVectorizer(ngram_range=(1, 2), min_df=2, max_features=200000, sublinear_tf=True)
    c = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5), min_df=3, max_features=200000, sublinear_tf=True)
    X = hstack([w.fit_transform([r["text"] for r in fit_rows]), c.fit_transform([r["text"] for r in fit_rows])]).tocsr()
    return (lambda rs: hstack([w.transform([r["text"] for r in rs]), c.transform([r["text"] for r in rs])]).tocsr()), X


def fit(rows):
    tf, X = feats(rows)
    y = Y(rows)
    models = [LogisticRegression(C=4.0, max_iter=2000, class_weight="balanced").fit(X, y[:, j]) for j in range(len(CLASSES))]
    return lambda rs: np.column_stack([m.predict_proba(tf(rs))[:, 1] for m in models])


folds = sorted({r["fold"] for r in pool})
oof = np.zeros((len(pool), len(CLASSES)))
for f in folds:
    tr = [r for r in pool if r["fold"] != f]
    idx = [i for i, r in enumerate(pool) if r["fold"] == f]
    oof[idx] = fit(tr)([pool[i] for i in idx])
yp = Y(pool)
thr = {}
for j, c in enumerate(CLASSES):
    best = (0, 0.5)
    for t in np.arange(0.05, 0.96, 0.01):
        p = oof[:, j] >= t; tp = (p & (yp[:, j] == 1)).sum(); fp = (p & (yp[:, j] == 0)).sum(); fn = (~p & (yp[:, j] == 1)).sum()
        f1 = 2 * tp / max(1, 2 * tp + fp + fn)
        best = max(best, (f1, round(float(t), 2)))
    thr[c] = best[1]
res["tfidf_lr"] = {"thresholds": thr, "oof": report(pool, oof, thr)}
predict = fit(pool)
for n in LOCKED:
    rows = load(n)
    if rows:
        res["tfidf_lr"][n] = report(rows, predict(rows), thr)

json.dump(res, open(OUT, "w"), indent=1)
print(json.dumps({k: (v if k != "tfidf_lr" else {n: v.get(n, {}) for n in ["oof"] + LOCKED}) for k, v in res.items()}, indent=1)[:6000])
