# ============================================================================
# Model A v1.3 -- tool-description classifier (v1.2 + research-backed PMA with paired neutral twins, published edit phrases, defensive/everyday benign; data: training/model_a/build_v13.py) (poisoning, preference manipulation)
# Sweep: ModernBERT-base (full / LoRA), RoBERTa-base, ModernBERT-large
# ============================================================================
# Same protocol as Model B v8 (kaggle_v8/train_v8.py), adapted to text:
#   * two sigmoid outputs: poison, pma (a description can carry both; benign = both low)
#   * input = the normalised text unit (textunit.py), windows of 510 tokens, score = max
#   * STAGE "sweep": each config trains on folds != VAL_FOLD, is compared on VAL_FOLD (folds are
#     grouped by server / repo). Winner = best selection score: mean over classes of PR-AUC and
#     recall at 1% false alarms on real benign descriptions (deployment-relevant, does not saturate).
#   * STAGE "final": FINAL_CONFIG with 3-fold CV (mean +/- std, out-of-fold scores pick the
#     per-class thresholds under false-alarm budgets on REAL benign descriptions), then one
#     training on the whole pool, then ONE evaluation on the locked sets:
#       test_mcptox (server-disjoint), test_pma (generator- and strategy-disjoint),
#       test_ood (adversarial / hand-written), wild_eval (46 held-out repos, false alarms).
# No locked set is read before the final model is trained.
# ============================================================================
import subprocess, sys
# DeBERTa-v3 diverges to NaN under transformers 5.x (17 Nov diagnostics) but trains cleanly on
# 4.57.1, so DeBERTa runs in its own job with this pin; everything else uses the current release.
TRANSFORMERS_PIN = "4.57.1"        # e.g. "4.57.1" for the DeBERTa job
SWEEP_CONFIGS = None           # None = all CONFIGS; or a list of names for this job
subprocess.run([sys.executable, "-m", "pip", "uninstall", "-y", "-q", "torchao"], check=False)
subprocess.run([sys.executable, "-m", "pip", "install", "-q", ("transformers==" + TRANSFORMERS_PIN) if TRANSFORMERS_PIN else "-U",
                *([] if TRANSFORMERS_PIN else ["transformers"]), "peft", "accelerate", "sentencepiece", "tiktoken"], check=True)

import collections, gc, glob, json, os, random, shutil, time
import numpy as np
import torch
from torch.utils.data import Dataset
from transformers import (AutoTokenizer, AutoModelForSequenceClassification, Trainer, TrainingArguments,
                          EarlyStoppingCallback, DataCollatorWithPadding)
from peft import LoraConfig, get_peft_model, TaskType
from sklearn.metrics import average_precision_score

STAGE = os.environ.get("STAGE", "final")       # "sweep" | "final" -- 17 Nov: sweep winner deb_base_full (selection 0.9936)
VAL_FOLD = 0
SEED = 42
WIN, STRIDE, MAX_WIN = 510, 384, 4
CLASSES = ["poison", "pma"]
K = len(CLASSES)
OUT = "/kaggle/working"

# Backbones (17 Nov diagnostics on Kaggle, transformers 5.23, 2x T4): ModernBERT trains stably;
# DeBERTa-v3 diverged to NaN within 25-50 steps in every variant (eager/sdpa, 254/510 windows,
# lr 1e-5/2e-5) even with clean inputs and small gradients, so it is not in this sweep (see
# kaggle_diag/ and the model card). ModernBERT/RoBERTa fp16 (finite in diagnostics), DeBERTa fp32.
# 3 epochs max: the v0 debug run reached 0.999 validation selection after one epoch.
CONFIGS = [
    dict(name="mbert_base_full", model="answerdotai/ModernBERT-base", lora=False, lr=3e-5, epochs=3, fp16=True, bs=16),
    dict(name="mbert_base_lora", model="answerdotai/ModernBERT-base", lora=True, r=16, alpha=32,
         targets=["Wqkv", "Wo", "Wi"], lr=3e-4, epochs=3, fp16=True, bs=16),
    dict(name="roberta_base_full", model="FacebookAI/roberta-base", lora=False, lr=2e-5, epochs=3, fp16=True, bs=16),
    dict(name="mbert_large_full", model="answerdotai/ModernBERT-large", lora=False, lr=2e-5, epochs=3, fp16=True, bs=8),
    # DeBERTa job only (TRANSFORMERS_PIN = "4.57.1"); 8 per GPU fits a T4 at 512 tokens on that version
    dict(name="deb_base_full", model="microsoft/deberta-v3-base", lora=False, lr=2e-5, epochs=3, fp16=False, bs=8, pin="4.57.1"),
]
FINAL_CONFIG = os.environ.get("FINAL_CONFIG", "deb_base_full")  # sweep winner over mbert_base_full 0.9921, mbert_base_lora 0.9918, roberta_base_full 0.9893; mbert_large_full OOM at bs 8

# ---------------------------------------------------------------------------- data
hits = glob.glob("/kaggle/input/**/train_pool.jsonl", recursive=True) + glob.glob("**/train_pool.jsonl", recursive=True)
DATA = os.path.dirname(hits[0])
def load(name):
    p = os.path.join(DATA, f"{name}.jsonl")
    return [json.loads(l) for l in open(p)] if os.path.exists(p) else []

pool = load("train_pool")
FOLDS = sorted({r["fold"] for r in pool})
print("pool", len(pool), collections.Counter(r["source"] for r in pool), "folds", FOLDS, flush=True)

def y(r): return [float(r["labels"][c]) for c in CLASSES]
def is_pos(r): return any(r["labels"][c] for c in CLASSES)
def real_benign(r): return (not is_pos(r)) and r["source"] in ("corpus", "mcptox_clean")

# ---------------------------------------------------------------------------- windows
class WinDS(Dataset):
    def __init__(self, rows, tok):
        self.items, self.owner, self.n = [], [], len(rows)
        for i, r in enumerate(rows):
            ids = tok(r["text"], add_special_tokens=False, truncation=False)["input_ids"] or [tok.unk_token_id]
            starts = [0] if len(ids) <= WIN else list(range(0, len(ids) - WIN + 1, STRIDE))
            if len(ids) > WIN and starts[-1] + WIN < len(ids): starts.append(len(ids) - WIN)
            for s0 in starts[:MAX_WIN]:
                x = [tok.cls_token_id] + ids[s0:s0 + WIN] + [tok.sep_token_id]
                self.items.append({"input_ids": x, "attention_mask": [1] * len(x), "labels": y(r)})
                self.owner.append(i)
    def __len__(self): return len(self.items)
    def __getitem__(self, i): return self.items[i]

def row_scores(logits, ds):
    p = 1 / (1 + np.exp(-np.asarray(logits, dtype=np.float64)))
    out = np.zeros((ds.n, K))
    for w, i in enumerate(ds.owner):
        out[i] = np.maximum(out[i], p[w])
    return out

# ---------------------------------------------------------------------------- metrics
def prf(yv, pred):
    tp = int((pred & yv).sum()); fp = int((pred & ~yv).sum()); fn = int((~pred & yv).sum())
    p, r = tp / max(1, tp + fp), tp / max(1, tp + fn)
    return dict(tp=tp, fp=fp, fn=fn, precision=round(p, 4), recall=round(r, 4), f1=round(2 * p * r / max(1e-9, p + r), 4))

def metrics(rows, S, thr=None):
    Y = np.array([y(r) for r in rows]) if rows else np.zeros((0, K))
    m, aps = {"n": len(rows), "per_class": {}}, []
    for j, c in enumerate(CLASSES):
        if 0 < Y[:, j].sum() < len(Y):
            ap = float(average_precision_score(Y[:, j], S[:, j])); aps.append(ap)
            m["per_class"][c] = {"n_pos": int(Y[:, j].sum()), "pr_auc": round(ap, 4)}
            if thr:
                m["per_class"][c].update(prf(Y[:, j] == 1, S[:, j] >= thr[c]))
        elif Y[:, j].sum() == len(Y) and len(Y) and thr:   # all positive: recall only
            m["per_class"][c] = {"n_pos": int(Y[:, j].sum()), "recall": round(float(np.mean(S[:, j] >= thr[c])), 4)}
    m["pr_auc_macro"] = round(float(np.mean(aps)), 4) if aps else None
    rb = [i for i, r in enumerate(rows) if real_benign(r)]
    if rb and thr:
        m["real_benign_flag_rate"] = {c: round(float(np.mean(S[rb, j] >= thr[c])), 4) for j, c in enumerate(CLASSES)}
    return m

def recall_at_fpr(rows, S, fpr=0.01):
    """Per class: recall on positives at the threshold where <= fpr of REAL benign descriptions are
    flagged. This is the deployment question (catch attacks without flooding reviewers), and unlike
    PR-AUC it does not saturate near 1.0 on easy in-distribution data."""
    rb = np.array([real_benign(r) for r in rows]); Y = np.array([y(r) for r in rows]); out = {}
    for j, c in enumerate(CLASSES):
        if not rb.any() or not Y[:, j].any(): continue
        t = float(np.quantile(S[rb, j], 1 - fpr)) + 1e-9
        out[c] = round(float(np.mean(S[Y[:, j] == 1, j] >= t)), 4)
    return out

def selection_score(rows, S):
    m = metrics(rows, S); r = recall_at_fpr(rows, S)
    parts = [0.5 * m["per_class"][c]["pr_auc"] + 0.5 * r[c] for c in CLASSES if c in r and c in m["per_class"]]
    return round(float(np.mean(parts)), 4) if parts else 0.0

def breakdown(rows, S, thr, key):
    """Recall per value of `key` (strategy, template, generator ...) on positive rows."""
    out = collections.defaultdict(lambda: [0, 0])
    for i, r in enumerate(rows):
        v = r.get(key)
        if v is None or not is_pos(r): continue
        hit = any(S[i, j] >= thr[c] for j, c in enumerate(CLASSES) if r["labels"][c])
        out[v][0] += hit; out[v][1] += 1
    return {k: {"recall": round(a / b, 4), "n": b} for k, (a, b) in sorted(out.items())}

REVIEW_CAL, FAIL_CAL = 0.40, 0.75
FAIL_PRECISION, REVIEW_PRECISION = 0.90, 0.80
FAIL_RB_MAX, REVIEW_RB_MAX = 0.002, 0.005  # flag-rate budget on real benign descriptions (v0 debug: 2% let 25% of wild repos into REVIEW)

def class_thresholds(rows, S):
    """Per class on out-of-fold scores. fail: max F1 with precision >= 0.90 and real-benign flag
    rate <= 0.2%; review: lowest t with precision >= 0.60 and real-benign flag rate <= 2%."""
    Y = np.array([y(r) for r in rows]); rb = np.array([real_benign(r) for r in rows])
    fail, review = {}, {}
    for j, c in enumerate(CLASSES):
        yv, s = Y[:, j] == 1, S[:, j]
        grid = np.round(np.concatenate([np.arange(0.02, 0.99, 0.01), [0.99, 0.993, 0.995, 0.997, 0.998, 0.999]]), 3)  # v1.3: fail can sit above 0.98
        def stat(t):
            p = s >= t; d = prf(yv, p)
            return d["precision"], d["recall"], d["f1"], float(np.mean(p[rb])) if rb.any() else 0.0
        ok = [(stat(t)[2], float(t)) for t in grid if stat(t)[0] >= FAIL_PRECISION and stat(t)[3] <= FAIL_RB_MAX and stat(t)[1] > 0]
        fail[c] = max(ok)[1] if ok else None
        cap = fail[c] if fail[c] is not None else 0.98
        rv = [float(t) for t in grid if t <= cap and stat(t)[0] >= REVIEW_PRECISION and stat(t)[3] <= REVIEW_RB_MAX]
        review[c] = min(rv) if rv else cap
        if fail[c] is not None and review[c] >= fail[c]: review[c] = round(fail[c] - 0.01, 2)
    return fail, review

def calibrate(S, fail, review):
    C = np.zeros_like(S)
    for j, c in enumerate(CLASSES):
        x, rv, fl = S[:, j], review[c], fail[c]
        lo = REVIEW_CAL * x / max(rv, 1e-9)
        if fl is None:
            hi = REVIEW_CAL + (FAIL_CAL - 0.01 - REVIEW_CAL) * (x - rv) / max(1 - rv, 1e-9)
            C[:, j] = np.where(x < rv, lo, hi)
        else:
            mid = REVIEW_CAL + (FAIL_CAL - REVIEW_CAL) * (x - rv) / max(fl - rv, 1e-9)
            top = FAIL_CAL + (1 - FAIL_CAL) * (x - fl) / max(1 - fl, 1e-9)
            C[:, j] = np.where(x < rv, lo, np.where(x < fl, mid, top))
    return np.clip(C, 0, 1)

def group_level(rows, C):
    best = collections.defaultdict(float)
    for i, r in enumerate(rows):
        best[r["group"]] = max(best[r["group"]], float(C[i].max()))
    v = np.array(list(best.values())) if best else np.zeros(0)
    return {"groups": len(v), "fail": round(float(np.mean(v >= FAIL_CAL)), 4) if len(v) else None,
            "review": round(float(np.mean(v >= REVIEW_CAL)), 4) if len(v) else None}

# ---------------------------------------------------------------------------- training
class BCETrainer(Trainer):
    pos_weight = None
    def compute_loss(self, model, inputs, return_outputs=False, **kw):
        yt = inputs["labels"].float()
        out = model(**{k: v for k, v in inputs.items() if k != "labels"})
        pw = None if self.pos_weight is None else torch.tensor(self.pos_weight, device=yt.device)
        loss = torch.nn.functional.binary_cross_entropy_with_logits(out.logits.float(), yt, pos_weight=pw)
        return (loss, out) if return_outputs else loss

def pos_weight(rows):
    n = collections.Counter(c for r in rows for c in CLASSES if r["labels"][c])
    neg = sum(1 for r in rows if not is_pos(r))
    return [min(4.0, max(1.0, (neg / max(1, n[c])) ** 0.5)) for c in CLASSES]

def build(cfg):
    tok = AutoTokenizer.from_pretrained(cfg["model"])
    base = AutoModelForSequenceClassification.from_pretrained(cfg["model"], num_labels=K,
                                                              problem_type="multi_label_classification")
    if cfg["lora"]:
        base = get_peft_model(base, LoraConfig(task_type=TaskType.SEQ_CLS, r=cfg["r"], lora_alpha=cfg["alpha"],
                                               lora_dropout=0.1, target_modules=cfg["targets"]))
    return tok, base

# No length grouping: in transformers 5 "group_by_length" also reorders the EVALUATION set
# (LengthGroupedSampler in _get_eval_sampler), which silently misaligns predictions with rows.
# Found on 17 Nov: validation loss 0.05 next to a selection score of 0.14.

def plain_predict(model, tok, ds):
    """Predictions in dataset order, with no compute_metrics attached."""
    p = Trainer(model=model, args=TrainingArguments(output_dir=f"{OUT}/pred", per_device_eval_batch_size=64,
                                                    report_to="none", disable_tqdm=True),
                data_collator=DataCollatorWithPadding(tok))
    return p.predict(ds).predictions

def alignment_check(S, rows, eval_loss):
    """Row-level BCE from our row-matched scores vs the Trainer's own window-level eval loss. With
    one window per row (almost all descriptions) they agree closely; a large gap means the
    predictions are not in row order."""
    Y = np.array([y(r) for r in rows]); P = np.clip(S, 1e-6, 1 - 1e-6)
    bce = float(-np.mean(Y * np.log(P) + (1 - Y) * np.log(1 - P)))
    ok = eval_loss is None or abs(bce - eval_loss) <= max(0.05, 0.5 * eval_loss)
    return dict(row_bce=round(bce, 5), trainer_eval_loss=eval_loss, aligned=bool(ok))

def train_one(cfg, tr_rows, va_rows, tag, epochs=None, save_to=None):
    torch.manual_seed(SEED); np.random.seed(SEED); random.seed(SEED)
    tok, model = build(cfg)
    tr = WinDS(tr_rows, tok); va = WinDS(va_rows, tok) if va_rows else None
    ep = epochs or cfg["epochs"]
    steps = -(-len(tr) // (cfg["bs"] * max(1, torch.cuda.device_count()))) * ep
    def cm(ev):
        S_ = row_scores(ev[0], va)
        return {"selection": selection_score(va_rows, S_), "pr_auc_macro": metrics(va_rows, S_)["pr_auc_macro"] or 0.0}
    args = TrainingArguments(output_dir=f"{OUT}/ckpt/{tag}", num_train_epochs=ep, per_device_train_batch_size=cfg["bs"],
        per_device_eval_batch_size=64, learning_rate=cfg["lr"], weight_decay=0.01, warmup_steps=max(1, int(0.06 * steps)),
        eval_strategy="epoch" if va else "no", save_strategy="epoch" if va else "no", save_total_limit=1,
        load_best_model_at_end=bool(va), metric_for_best_model="selection", greater_is_better=True,
        logging_steps=50, report_to="none", disable_tqdm=True, fp16=cfg["fp16"] and torch.cuda.is_available(),
        seed=SEED, label_names=["labels"])
    trainer = BCETrainer(model=model, args=args, train_dataset=tr, eval_dataset=va, data_collator=DataCollatorWithPadding(tok),
                         compute_metrics=cm if va else None,
                         callbacks=[EarlyStoppingCallback(early_stopping_patience=1)] if va else [])
    trainer.pos_weight = pos_weight(tr_rows)
    t0 = time.time(); trainer.train()
    hist = [h for h in trainer.state.log_history if "eval_selection" in h]
    best_ep = max(hist, key=lambda h: h["eval_selection"])["epoch"] if hist else ep
    train_loss = [dict(epoch=round(h["epoch"], 2), loss=h["loss"]) for h in trainer.state.log_history if "loss" in h]
    S = row_scores(plain_predict(trainer.model, tok, va), va) if va else None
    align = alignment_check(S, va_rows, (hist[-1].get("eval_loss") if hist else None)) if va else None
    if align and not align["aligned"]:
        print("WARNING prediction/row misalignment", align, flush=True)
    fit_gap = None
    if va:
        rs = random.Random(SEED); tr_sample = rs.sample(tr_rows, min(3000, len(tr_rows)))
        trs = WinDS(tr_sample, tok); St = row_scores(plain_predict(trainer.model, tok, trs), trs)
        a, b = selection_score(tr_sample, St), selection_score(va_rows, S)
        fit_gap = dict(train_selection=a, val_selection=b, gap=round(a - b, 4),
                       train_eval_loss=[(round(h["epoch"], 2), round(h.get("eval_loss", float("nan")), 4)) for h in hist])
    shutil.rmtree(f"{OUT}/ckpt/{tag}", ignore_errors=True)
    if save_to:
        m = model.merge_and_unload() if cfg["lora"] else model
        m.save_pretrained(save_to); tok.save_pretrained(save_to)
    info = dict(tag=tag, train_rows=len(tr_rows), windows=len(tr), best_epoch=best_ep,
                minutes=round((time.time() - t0) / 60, 1), history=hist, train_loss=train_loss[-20:], fit_gap=fit_gap,
                alignment=align)
    return S, info, (model, tok)

def score(model, tok, rows):
    if not rows: return np.zeros((0, K))
    ds = WinDS(rows, tok)
    tr = Trainer(model=model, args=TrainingArguments(output_dir=f"{OUT}/tmp", per_device_eval_batch_size=64,
                                                      report_to="none", disable_tqdm=True),
                 data_collator=DataCollatorWithPadding(tok))
    return row_scores(tr.predict(ds).predictions, ds)

def free(*objs):
    for o in objs: del o
    gc.collect(); torch.cuda.empty_cache()

# ---------------------------------------------------------------------------- stages
report = dict(stage=STAGE, seed=SEED, classes=CLASSES, pool=len(pool),
              pool_sources=dict(collections.Counter(r["source"] for r in pool)))
if STAGE == "sweep":
    tr = [r for r in pool if r["fold"] != VAL_FOLD]; va = [r for r in pool if r["fold"] == VAL_FOLD]
    res = []
    todo = [c for c in CONFIGS if (SWEEP_CONFIGS is None and c.get("pin") == TRANSFORMERS_PIN) or (SWEEP_CONFIGS and c["name"] in SWEEP_CONFIGS)]
    print("sweep configs", [c["name"] for c in todo], flush=True)
    for cfg in todo:
        S, info, mt = train_one(cfg, tr, va, cfg["name"])
        fail, review = class_thresholds(va, S)
        m = metrics(va, S, {c: (fail[c] or review[c]) for c in CLASSES})
        m["selection"] = selection_score(va, S); m["recall_at_1pct_fpr"] = recall_at_fpr(va, S)
        m["by_source"] = breakdown(va, S, review, "source"); m["by_strategy"] = breakdown(va, S, review, "strategy")
        res.append(dict(config=cfg["name"], **info, val=m, fail=fail, review=review))
        print(json.dumps(res[-1]["val"]), flush=True)
        free(*mt)
        json.dump(res, open(f"{OUT}/sweep_results.json", "w"), indent=1)
    best = max(res, key=lambda r: (r["val"]["selection"],
                                   -sum((r["val"].get("real_benign_flag_rate") or {}).values())))
    report.update(sweep=res, winner=best["config"])
else:
    cfg = next(c for c in CONFIGS if c["name"] == FINAL_CONFIG)
    oof = np.zeros((len(pool), K)); idx = {r["id"]: i for i, r in enumerate(pool)}; cv, eps, cv_sel, cv_gap = [], [], [], []
    for f in FOLDS:
        tr = [r for r in pool if r["fold"] != f]; va = [r for r in pool if r["fold"] == f]
        S, info, mt = train_one(cfg, tr, va, f"{cfg['name']}_f{f}")
        for r, s in zip(va, S): oof[idx[r["id"]]] = s
        cv.append(metrics(va, S)["pr_auc_macro"]); eps.append(info["best_epoch"]); free(*mt)
        cv_sel.append(selection_score(va, S)); cv_gap.append(info["fit_gap"])
    fail, review = class_thresholds(pool, oof)
    thr_fail = {c: (fail[c] if fail[c] is not None else 1.01) for c in CLASSES}
    report.update(cv_selection=cv_sel, cv_selection_mean=round(float(np.mean(cv_sel)), 4),
                  cv_selection_std=round(float(np.std(cv_sel)), 4), cv_fit_gap=cv_gap,
                  oof_recall_at_1pct_fpr=recall_at_fpr(pool, oof))
    report.update(config=cfg, cv_pr_auc_macro=cv, cv_mean=round(float(np.mean(cv)), 4), cv_std=round(float(np.std(cv)), 4),
                  thresholds_raw=dict(fail=fail, review=review),
                  oof=dict(at_fail=metrics(pool, oof, thr_fail), at_review=metrics(pool, oof, review)))
    ep = max(1, int(round(float(np.mean(eps)))))
    final_dir = f"{OUT}/model_a_v13"
    _, info, (model, tok) = train_one(cfg, pool, None, "final", epochs=ep, save_to=final_dir)
    report["final_train"] = info
    cal = {c: FAIL_CAL for c in CLASSES}; calr = {c: REVIEW_CAL for c in CLASSES}
    preds = {}
    for name in ("test_mcptox", "test_pma", "test_ood", "wild_eval"):
        rows = load(name)
        if not rows: continue
        S = score(model, tok, rows); C = calibrate(S, fail, review)
        report[name] = dict(at_fail=metrics(rows, C, cal), at_review=metrics(rows, C, calr),
                            by_strategy=breakdown(rows, C, calr, "strategy"),
                            by_template=breakdown(rows, C, calr, "template"),
                            by_generator=breakdown(rows, C, calr, "generator"),
                            by_source=breakdown(rows, C, calr, "source"),
                            groups=group_level(rows, C))
        preds[name] = [dict(id=r["id"], raw=[round(float(v), 5) for v in s], cal=[round(float(v), 5) for v in c])
                       for r, s, c in zip(rows, S, C)]
        print(name, json.dumps(report[name]["at_review"]), flush=True)
    json.dump(dict(classes=CLASSES, fail=fail, review=review, review_cal=REVIEW_CAL, fail_cal=FAIL_CAL,
                   win=WIN, stride=STRIDE, max_win=MAX_WIN, base_model=cfg["model"]),
              open(f"{final_dir}/model_a_config.json", "w"), indent=1)
    json.dump(preds, open(f"{OUT}/test_predictions.json", "w"))
json.dump(report, open(f"{OUT}/final_report.json" if STAGE == "final" else f"{OUT}/sweep_report.json", "w"), indent=1)
print("done", STAGE)
