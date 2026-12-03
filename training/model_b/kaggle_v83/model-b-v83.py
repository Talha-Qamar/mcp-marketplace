# ============================================================================
# Model B v8.3 -- multi-label code-vulnerability classifier (UniXcoder + LoRA)
# ============================================================================
# v8.3 (Final-1, training/AUDIT_A_B.md B4; data built by training/model_b/build_v83.py):
#   * the 9 repositories that are also in the marketplace evaluation are gone from the pool;
#   * 123 hard negatives from v8.2's false alarms on real MCP code (taint-confirmed: no parameter
#     reaches a sink), source "mcp_hardneg"; they are ordinary "hard" negatives below, so they also
#     enter the out-of-fold negatives the per-class thresholds are tuned on (MCP false alarms);
#   * pairwise margin loss: a vulnerable function must outscore its own fixed twin on its class
#     logit by PAIR_MARGIN (pairs share an advisory id: <id>-vuln / <id>-fixed);
#   * wild_eval is now only the held-out half of the wild repositories (the other half supplied the
#     hard negatives); v8.2 on the same half is in the dataset's stats_v83.json.
# ============================================================================
# Classes: cmdi (command injection), path (path traversal), ssrf, codei (code injection),
# sqli, deser (unsafe deserialization), backdoor. A class is trained only if it has at least
# MIN_POS vulnerable functions in the training pool (backdoor has none yet).
#
# One output per class (sigmoid). Function score per class = max over its 510-token windows.
# Marketplace score = max over classes; the top class names the evidence category.
#
# v8.1: Model B is an end-to-end scanner (raw code in, verdict out). Input tracing / taint is
# the separate AST analyzer, not a Model B input. Training therefore also includes real corpus
# functions that use risky APIs with literal-only arguments (source "corpus_literal", safe), so
# the model learns that execSync("git status") is not command injection.
#
# STAGE = "sweep": every config in CONFIGS is trained on folds != VAL_FOLD and compared on
#                  VAL_FOLD (repo-grouped). Winner = best macro PR-AUC, ties broken by the
#                  ordinary-code false-alarm rate. No test set is touched.
# STAGE = "final": the chosen config (FINAL_CONFIG) is trained on each fold (3 in v8.2; cross-
#                  validation -> mean +/- std, and out-of-fold scores used to pick the decision
#                  thresholds), then once on the whole pool with the CV-average epoch count,
#                  and only then evaluated ONCE on the three test sets and the wild set.
# ============================================================================
import subprocess, sys
subprocess.run([sys.executable, "-m", "pip", "uninstall", "-y", "-q", "torchao"], check=False)
subprocess.run([sys.executable, "-m", "pip", "install", "-q", "-U", "transformers", "peft", "accelerate"], check=True)

import gc, glob, json, os, random, shutil, time, collections
import numpy as np
import torch
from torch.utils.data import Dataset
from transformers import (AutoTokenizer, AutoModelForSequenceClassification, Trainer, TrainingArguments,
                          EarlyStoppingCallback, DataCollatorWithPadding)
from peft import LoraConfig, get_peft_model, TaskType
from sklearn.metrics import average_precision_score, roc_auc_score

STAGE = "final"            # "sweep" | "final"  -- run the sweep first, then set FINAL_CONFIG and "final"
VAL_FOLD = 0
SEED = 42
MIN_POS = 30
WIN, STRIDE, MAX_TRAIN_WIN, MAX_EVAL_WIN = 510, 256, 6, 64
VAL_ORDINARY_CAP = 1500    # ordinary corpus functions scored per validation fold (false-alarm rate)
VAL_LITERAL_CAP = 1500     # literal-only risky-API functions scored per validation fold (v8.1)
PRECISION_FLOOR = 0.70
OUT = "/kaggle/working"

PAIR_MARGIN, PAIR_BATCH = 1.0, 4   # logit margin; pairs added to every training step
EVAL_REPOS = {"aiondadotcom/mcp-ssh", "alfonsograziano/node-code-sandbox-mcp", "elgentos/magento2-dev-mcp",
              "sunwood-ai-labs/github-kanban-mcp-server", "awslabs/mcp", "firecrawl/firecrawl-mcp-server",
              "microsoft/playwright-mcp", "tavily-ai/tavily-mcp", "upstash/context7"}

CONFIGS_V8 = [
    # baseline = run-01 winner settings, multi-label
    dict(name="gcb_r32",      model="microsoft/graphcodebert-base", lora=True, r=32, alpha=64,
         targets=["query", "key", "value", "dense"], lr=2e-4, epochs=6, synth=1.0, ord_ratio=1.0),
    # twice as much ordinary code among the negatives: fewer false alarms, any recall cost?
    dict(name="gcb_r32_ord2", model="microsoft/graphcodebert-base", lora=True, r=32, alpha=64,
         targets=["query", "key", "value", "dense"], lr=2e-4, epochs=6, synth=1.0, ord_ratio=2.0),
    # more adapter capacity
    dict(name="gcb_r64",      model="microsoft/graphcodebert-base", lora=True, r=64, alpha=128,
         targets=["query", "key", "value", "dense"], lr=2e-4, epochs=6, synth=1.0, ord_ratio=1.0),
    # less adapter capacity
    dict(name="gcb_r16_qv",   model="microsoft/graphcodebert-base", lora=True, r=16, alpha=32,
         targets=["query", "value"], lr=3e-4, epochs=6, synth=1.0, ord_ratio=1.0),
    # without the synthetic command-injection twins
    dict(name="gcb_r32_nosyn", model="microsoft/graphcodebert-base", lora=True, r=32, alpha=64,
         targets=["query", "key", "value", "dense"], lr=2e-4, epochs=6, synth=0.0, ord_ratio=1.0),
    # different backbone, same adapter
    dict(name="unix_r32",     model="microsoft/unixcoder-base", lora=True, r=32, alpha=64,
         targets=["query", "key", "value", "dense"], lr=2e-4, epochs=6, synth=1.0, ord_ratio=1.0,
         lit_ratio=1.0),
    # full fine-tune (all 125M weights)
    dict(name="gcb_full",     model="microsoft/graphcodebert-base", lora=False, lr=2e-5, epochs=5,
         synth=1.0, ord_ratio=1.0),
]
_U = dict(model="microsoft/unixcoder-base", lora=True, r=32, alpha=64, targets=["query", "key", "value", "dense"],
          lr=2e-4, epochs=6, lit_ratio=1.0)
# Sweep 1 (2026-12-02, eval/results/model_b_v83_sweep.md): unix_r32 0.7245, unix_r32_pair 0.7545 (winner),
# unix_r32_pair_ord2 0.7098, unix_r32_pair_nosyn 0.7034 macro PR-AUC on fold 0.
# Sweep 2: the data audit found two shortcuts in the ordinary negatives: positive rate by language
# (JS 12.5%, Python 4.8%, TS 2.1%) and length (vulnerable median 1,096 chars vs ordinary 453).
# strat=True samples the ordinary negatives with the same language x length-quartile mix as the
# training positives (validation rows are unchanged, so scores stay comparable with sweep 1).
CONFIGS = [
    # control, rerun so per-language numbers exist for it
    dict(name="unix_r32_pair",            **_U, synth=1.0, ord_ratio=1.0, pair_w=0.5),
    # + language/length-matched ordinary negatives
    dict(name="unix_r32_pair_strat",      **_U, synth=1.0, ord_ratio=1.0, pair_w=0.5, strat=True),
    # + half the synthetic cmdi twins (cmdi is ~8x deser with all of them)
    dict(name="unix_r32_pair_strat_syn05", **_U, synth=0.5, ord_ratio=1.0, pair_w=0.5, strat=True),
]
FINAL_CONFIG = "unix_r32_pair"   # sweep 1+2 winner (0.7547 macro PR-AUC; strat 0.7226, strat_syn05 0.7106)

# ---------------------------------------------------------------------------- data
hits = glob.glob("/kaggle/input/**/train_pool.jsonl", recursive=True) + glob.glob("**/train_pool.jsonl", recursive=True)
DATA = os.path.dirname(hits[0])
def load(name):
    p = os.path.join(DATA, f"{name}.jsonl")
    return [json.loads(l) for l in open(p)] if os.path.exists(p) else []

pool, synth = load("train_pool"), load("synthetic_train")
tests = {n: load(n) for n in ("test_fresh_cmdi", "test_v6", "test_mcp_new")}
wild = load("wild_eval")
ALL_CLASSES = ["cmdi", "path", "ssrf", "codei", "sqli", "deser", "backdoor"]
# v8.1 data must be mounted (literal-only negatives); stop early rather than train on the old version
assert any(r["source"] == "corpus_literal" for r in pool), "dataset v8.1 expected (no corpus_literal rows)"
# v8.2 data must be mounted (hand-reviewed advisory labels); stop early rather than train on v8.1
assert all(r.get("review_verdict") for r in pool if r["source"] == "adv"), "dataset v8.2 expected (review_verdict)"
# v8.3 data must be mounted: evaluation repositories removed, MCP hard negatives present
def _repo(u): return "/".join(u.lower().replace("https://github.com/", "").rstrip("/").split("/")[:2])
assert not any(_repo(r["repo"]) in EVAL_REPOS for r in pool), "dataset v8.3 expected (evaluation repos still in pool)"
assert any(r["source"] == "mcp_hardneg" for r in pool), "dataset v8.3 expected (no mcp_hardneg rows)"
pos_count = collections.Counter(c for r in pool for c, v in r["labels"].items() if v)
CLASSES = [c for c in ALL_CLASSES if pos_count[c] >= MIN_POS]
K = len(CLASSES)
print("positives per class in pool:", dict(pos_count), "-> trained classes:", CLASSES)

def lab_vec(r):
    return [float(r["labels"][c]) for c in CLASSES] if r.get("labels") else [0.0] * K
def kind(r):
    if r["label"] == 1: return "vuln"
    if r["source"] == "corpus_literal": return "literal"
    return "ordinary" if r["source"] == "corpus" else "hard"
def text(r): return r.get("model_code") or r.get("normalized_code") or r["code"]

def strat_sample(cands, ref, n, rng):
    """Sample n rows of cands with the same language x length-quartile mix as ref (the positives)."""
    L = sorted(len(text(r)) for r in ref)
    edges = [L[int(q * (len(L) - 1))] for q in (0.25, 0.5, 0.75)]
    def cell(r):
        return (r["language"], sum(len(text(r)) > e for e in edges))
    want = collections.Counter(cell(r) for r in ref)
    by = collections.defaultdict(list)
    for r in cands: by[cell(r)].append(r)
    out = []
    for c, k in sorted(want.items()):
        k = round(n * k / len(ref)); pool_c = by.get(c, [])
        out += rng.sample(pool_c, min(k, len(pool_c)))
    if len(out) < n:   # a cell ran short: fill from the same languages, any length
        ids = {id(r) for r in out}
        rest = [r for r in cands if id(r) not in ids and r["language"] in {c[0] for c in want}]
        out += rng.sample(rest, min(n - len(out), len(rest)))
    return out

def split_rows(val_fold, cfg, seed):
    """Train = folds != val_fold: all vulnerable + all hard negatives + ordinary sample
    (ord_ratio x #vulnerable) + synthetic. Val = val_fold: all vulnerable + hard + capped ordinary."""
    rng = random.Random(seed)
    tr = [r for r in pool if r["fold"] != val_fold] if val_fold is not None else list(pool)
    va = [r for r in pool if r["fold"] == val_fold] if val_fold is not None else []
    tr_v = [r for r in tr if kind(r) == "vuln"]; tr_h = [r for r in tr if kind(r) == "hard"]
    tr_o = [r for r in tr if kind(r) == "ordinary"]
    n_ord = min(len(tr_o), int(cfg["ord_ratio"] * len(tr_v)))
    syn = []
    if cfg["synth"] > 0:
        syn = rng.sample(synth, int(len(synth) * cfg["synth"])) if cfg["synth"] < 1 else list(synth)
    ord_sample = rng.sample(tr_o, n_ord)   # always drawn, so the validation sample below is unchanged
    if cfg.get("strat"):
        ord_sample = strat_sample(tr_o, tr_v, n_ord, random.Random(seed + 7))
    train = tr_v + tr_h + ord_sample + syn
    tr_l = [r for r in tr if kind(r) == "literal"]
    lit_rng = random.Random(seed + 1)   # separate RNG: the other samples stay as in v8.0
    train += lit_rng.sample(tr_l, min(len(tr_l), int(cfg.get("lit_ratio", 0) * len(tr_v))))
    va_o = [r for r in va if kind(r) == "ordinary"]
    val = [r for r in va if kind(r) not in ("ordinary", "literal")] + rng.sample(va_o, min(VAL_ORDINARY_CAP, len(va_o)))
    va_l = [r for r in va if kind(r) == "literal"]
    val += lit_rng.sample(va_l, min(VAL_LITERAL_CAP, len(va_l)))
    return train, val

# ---------------------------------------------------------------------------- windows
class WindowDataset(Dataset):
    def __init__(self, rows, tok, train):
        self.items, self.owner, self.n_rows = [], [], len(rows)
        for ri, r in enumerate(rows):
            e = tok(text(r), add_special_tokens=False, return_offsets_mapping=True, truncation=False)
            ids, offs = e["input_ids"], e["offset_mapping"]
            if not ids: continue
            starts = [0] if len(ids) <= WIN else list(range(0, len(ids) - WIN + 1, STRIDE))
            if len(ids) > WIN and starts[-1] + WIN < len(ids): starts.append(len(ids) - WIN)
            y = lab_vec(r)
            cand = []
            for s0 in starts:
                e0 = min(s0 + WIN, len(ids))
                if train and r["label"] == 1 and len(starts) > 1 and r.get("focus_spans"):
                    cs, ce = offs[s0][0], offs[e0 - 1][1]
                    if not any(a < ce and b > cs for a, b in r["focus_spans"]):
                        continue   # window of a vulnerable function that holds none of the fixed lines
                cand.append((s0, e0))
            k = MAX_TRAIN_WIN if train else MAX_EVAL_WIN
            if len(cand) > k:
                cand = [cand[round(i * (len(cand) - 1) / (k - 1))] for i in range(k)]
            for s0, e0 in cand:
                x = [tok.cls_token_id] + ids[s0:e0] + [tok.sep_token_id]
                self.items.append({"input_ids": x, "attention_mask": [1] * len(x), "labels": y})
                self.owner.append(ri)
    def __len__(self): return len(self.items)
    def __getitem__(self, i): return self.items[i]

def row_scores(logits, ds):
    p = 1 / (1 + np.exp(-np.asarray(logits, dtype=np.float64)))
    out = np.zeros((ds.n_rows, K))
    for w, ri in enumerate(ds.owner):
        out[ri] = np.maximum(out[ri], p[w])
    return out

# ---------------------------------------------------------------------------- metrics
def metrics(rows, S, thr=None):
    Y = np.array([lab_vec(r) for r in rows]); anyy = np.array([r["label"] == 1 for r in rows], dtype=int)
    anys = S.max(1)
    m = {"per_class": {}}
    aps = []
    for j, c in enumerate(CLASSES):
        if 0 < Y[:, j].sum() < len(Y):
            ap = average_precision_score(Y[:, j], S[:, j]); aps.append(ap)
            m["per_class"][c] = {"n_pos": int(Y[:, j].sum()), "pr_auc": round(float(ap), 4)}
    m["pr_auc_macro"] = round(float(np.mean(aps)), 4) if aps else float("nan")
    if 0 < anyy.sum() < len(anyy):
        m["any_pr_auc"] = round(float(average_precision_score(anyy, anys)), 4)
        m["any_roc_auc"] = round(float(roc_auc_score(anyy, anys)), 4)
    if thr is not None:
        pred = anys >= thr
        tp = int((pred & (anyy == 1)).sum()); fp = int((pred & (anyy == 0)).sum()); fn = int((~pred & (anyy == 1)).sum())
        m.update(threshold=thr, recall=round(tp / max(1, tp + fn), 4), precision=round(tp / max(1, tp + fp), 4),
                 tp=tp, fp=fp, fn=fn)
        # right class: of the caught vulnerable functions, how many have their true class on top
        top = S.argmax(1)
        caught = [i for i in range(len(rows)) if pred[i] and anyy[i] == 1]
        m["top_class_correct"] = round(sum(Y[i, top[i]] == 1 for i in caught) / max(1, len(caught)), 4)
        ordn = [i for i, r in enumerate(rows) if r.get("source") == "corpus"]
        if ordn:
            m["ordinary_flag_rate"] = round(float(np.mean(anys[ordn] >= thr)), 4)
        litn = [i for i, r in enumerate(rows) if r.get("source") == "corpus_literal"]
        if litn:
            m["literal_flag_rate"] = round(float(np.mean(anys[litn] >= thr)), 4)
        for j, c in enumerate(CLASSES):
            if c in m["per_class"]:
                pos = Y[:, j] == 1
                m["per_class"][c]["recall"] = round(float(np.mean(anys[pos] >= thr)), 4)
        bl = {}
        for lang in sorted({r.get("language") for r in rows if r.get("language")}):
            vi = [i for i, r in enumerate(rows) if r.get("language") == lang and anyy[i] == 1]
            oi = [i for i, r in enumerate(rows) if r.get("language") == lang and r.get("source") == "corpus"]
            bl[lang] = {"n_vuln": len(vi), "recall": round(float(np.mean(anys[vi] >= thr)), 4) if vi else None,
                        "n_ordinary": len(oi), "ordinary_flag": round(float(np.mean(anys[oi] >= thr)), 4) if oi else None}
        m["by_language"] = bl
    return m

def pair_accuracy(rows, S):
    """Share of vulnerable/fixed twin pairs where the vulnerable function scores higher on its class."""
    ix = {r["id"]: i for i, r in enumerate(rows)}
    good = tot = 0
    for i, r in enumerate(rows):
        if r["id"].endswith("-vuln") and r["label"] == 1:
            j = ix.get(r["id"][: -len("-vuln")] + "-fixed")
            cls = [k for k, c in enumerate(CLASSES) if r["labels"].get(c)]
            if j is None or not cls: continue
            tot += 1; good += int(S[i, cls[0]] > S[j, cls[0]])
    return round(good / max(1, tot), 4), tot

def tune_threshold(rows, S, floor=PRECISION_FLOOR):
    """Max F2 on the any-class score subject to precision >= floor (middle of the best plateau)."""
    best, ts = -1, []
    for t in np.round(np.arange(0.05, 0.96, 0.01), 2):
        m = metrics(rows, S, float(t))
        if m["precision"] < floor: continue
        p, r = m["precision"], m["recall"]
        f2 = 5 * p * r / max(1e-9, 4 * p + r)
        if f2 > best + 1e-9: best, ts = f2, [float(t)]
        elif abs(f2 - best) <= 1e-9: ts.append(float(t))
    return round((ts[0] + ts[-1]) / 2, 2) if ts else 0.5

REVIEW_CAL, FAIL_CAL = 0.40, 0.75     # marketplace ruleset thresholds (ruleset.json)
FAIL_PRECISION, REVIEW_PRECISION = 0.70, 0.50
FAIL_ORD_MAX, REVIEW_ORD_MAX = 0.005, 0.01   # per-class false-alarm budget on ordinary code
FAIL_LIT_MAX, REVIEW_LIT_MAX = 0.02, 0.05    # ... and on literal-only risky-API code (v8.1)

def class_thresholds(rows, S):
    """Per class j, on out-of-fold scores: positives = rows of class j; negatives = non-vulnerable
    rows (fixed twins + ordinary code). Rows vulnerable to another class are left out.
    fail_j  : max F2 with precision >= 0.70 and ordinary flag rate <= 0.5%  (None if unreachable:
              the class can then only send code to review, never fail it)
    review_j: lowest t with precision >= 0.50 and ordinary flag rate <= 1%, capped at fail_j."""
    Y = np.array([lab_vec(r) for r in rows]); vul = np.array([r["label"] == 1 for r in rows])
    ordn = np.array([kind(r) == "ordinary" for r in rows])
    litn = np.array([kind(r) == "literal" for r in rows])
    fail, review = {}, {}
    for j, c in enumerate(CLASSES):
        keep = (Y[:, j] == 1) | ~vul
        y, s, o, li = Y[keep, j] == 1, S[keep, j], ordn[keep], litn[keep]
        def pr(t):
            p = s >= t; tp = int((p & y).sum()); fp = int((p & ~y).sum())
            return (tp / max(1, tp + fp), tp / max(1, int(y.sum())), float(np.mean(p[o])) if o.any() else 0.0,
                    float(np.mean(p[li])) if li.any() else 0.0)
        grid = np.round(np.arange(0.02, 0.99, 0.01), 2)
        best, ts = -1, []
        for t in grid:
            p, r, of, lf = pr(t)
            if p < FAIL_PRECISION or of > FAIL_ORD_MAX or lf > FAIL_LIT_MAX or r == 0: continue
            f2 = 5 * p * r / max(1e-9, 4 * p + r)
            if f2 > best + 1e-9: best, ts = f2, [float(t)]
            elif abs(f2 - best) <= 1e-9: ts.append(float(t))
        fail[c] = round((ts[0] + ts[-1]) / 2, 2) if ts else None
        cap = fail[c] if fail[c] is not None else 0.98
        ok = [float(t) for t in grid if t <= cap and pr(t)[0] >= REVIEW_PRECISION and pr(t)[2] <= REVIEW_ORD_MAX
              and pr(t)[3] <= REVIEW_LIT_MAX]
        review[c] = min(ok) if ok else cap
        if fail[c] is not None and review[c] >= fail[c]: review[c] = round(fail[c] - 0.01, 2)
    return fail, review

def repo_level(rows, a):
    """Share of repos whose highest function score reaches review / fail (wild repos are real,
    unlabelled MCP servers, so this is an upper bound on the repo-level false-alarm rate)."""
    best = collections.defaultdict(float)
    for i, r in enumerate(rows):
        best[r["repo"]] = max(best[r["repo"]], float(a[i]))
    v = np.array(list(best.values()))
    return {"repos": len(v), "fail": round(float(np.mean(v >= FAIL_CAL)), 4),
            "review": round(float(np.mean(v >= REVIEW_CAL)), 4)}

def calibrate(S, fail, review):
    """Raw per-class scores -> marketplace scale, piecewise linear per class:
    [0, review] -> [0, 0.40), [review, fail] -> [0.40, 0.75), [fail, 1] -> [0.75, 1].
    A class without a fail threshold maps [review, 1] -> [0.40, 0.74] (review only)."""
    C = np.zeros_like(S, dtype=np.float64)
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

def class_pos_weight(rows):
    """v8.2: after the label review the classes are uneven (cmdi has ~3x the positives of sqli or
    deser, plus the synthetic cmdi twins). Weight each class's positive term by
    sqrt(largest class count / own count), capped at 3, so small classes are not drowned out."""
    n = collections.Counter(c for r in rows if r.get("labels") for c, v in r["labels"].items() if v)
    top = max(n[c] for c in CLASSES)
    return [min(3.0, max(1.0, (top / max(1, n[c])) ** 0.5)) for c in CLASSES]

def build_pairs(rows, tok):
    """(vulnerable window, fixed-twin window, class index) for every twin pair in rows. The vulnerable
    window is the first one holding a fixed line (focus span); the fixed window starts at the same
    token offset (clamped), so both cover the same region of the function."""
    by_id = {r["id"]: r for r in rows}
    out = []
    for i, r in by_id.items():
        if not i.endswith("-vuln") or r["label"] != 1: continue
        f = by_id.get(i[: -len("-vuln")] + "-fixed")
        if f is None: continue
        cls = [j for j, c in enumerate(CLASSES) if r["labels"].get(c)]
        if not cls: continue
        ev = tok(text(r), add_special_tokens=False, return_offsets_mapping=True, truncation=False)
        ef = tok(text(f), add_special_tokens=False, truncation=False)
        iv, offs, ifx = ev["input_ids"], ev["offset_mapping"], ef["input_ids"]
        if not iv or not ifx: continue
        s0 = 0
        if len(iv) > WIN and r.get("focus_spans"):
            a = r["focus_spans"][0][0]
            k = next((t for t, (cs, ce) in enumerate(offs) if ce > a), 0)
            s0 = max(0, min(k - WIN // 4, len(iv) - WIN))
        sf = max(0, min(s0, len(ifx) - WIN))
        wrap = lambda ids: [tok.cls_token_id] + ids + [tok.sep_token_id]
        out.append((wrap(iv[s0:s0 + WIN]), wrap(ifx[sf:sf + WIN]), cls[0]))
    return out

class BCETrainer(Trainer):
    pos_weight = None
    pairs, pair_w, pad_id = (), 0.0, 0
    _prng = random.Random(SEED)
    def compute_loss(self, model, inputs, return_outputs=False, **kw):
        y = inputs["labels"].float()
        out = model(**{k: v for k, v in inputs.items() if k != "labels"})
        pw = None if self.pos_weight is None else torch.tensor(self.pos_weight, device=y.device)
        loss = torch.nn.functional.binary_cross_entropy_with_logits(out.logits.float(), y, pos_weight=pw)
        if model.training and self.pair_w > 0 and self.pairs:
            batch = self._prng.sample(self.pairs, min(PAIR_BATCH, len(self.pairs)))
            seqs = [b[0] for b in batch] + [b[1] for b in batch]
            L = max(len(x) for x in seqs)
            ids = torch.tensor([x + [self.pad_id] * (L - len(x)) for x in seqs], device=y.device)
            att = torch.tensor([[1] * len(x) + [0] * (L - len(x)) for x in seqs], device=y.device)
            z = model(input_ids=ids, attention_mask=att).logits.float()
            n = len(batch); c = torch.tensor([b[2] for b in batch], device=y.device)
            ar = torch.arange(n, device=y.device)
            margin = z[ar, c] - z[n + ar, c]
            loss = loss + self.pair_w * torch.relu(PAIR_MARGIN - margin).mean()
        return (loss, out) if return_outputs else loss

def build(cfg):
    tok = AutoTokenizer.from_pretrained(cfg["model"])
    base = AutoModelForSequenceClassification.from_pretrained(cfg["model"], num_labels=K,
                                                              problem_type="multi_label_classification")
    if cfg["lora"]:
        model = get_peft_model(base, LoraConfig(task_type=TaskType.SEQ_CLS, r=cfg["r"], lora_alpha=cfg["alpha"],
                                                lora_dropout=0.1, target_modules=cfg["targets"]))
    else:
        model = base
    return tok, model

def train_one(cfg, train_rows, val_rows, tag, epochs=None):
    torch.manual_seed(SEED); np.random.seed(SEED); random.seed(SEED)
    tok, model = build(cfg)
    tr = WindowDataset(train_rows, tok, train=True)
    va = WindowDataset(val_rows, tok, train=False) if val_rows else None
    n_gpu = max(1, torch.cuda.device_count())
    ep = epochs or cfg["epochs"]
    steps = -(-len(tr) // (8 * n_gpu)) * ep
    def cm(ev):
        return {"pr_auc_macro": metrics(val_rows, row_scores(ev[0], va))["pr_auc_macro"]}
    args = TrainingArguments(
        output_dir=f"{OUT}/ckpt/{tag}", num_train_epochs=ep, per_device_train_batch_size=8,
        per_device_eval_batch_size=32, learning_rate=cfg["lr"], weight_decay=0.01,
        warmup_steps=max(1, int(0.06 * steps)), eval_strategy="epoch" if va else "no",
        save_strategy="epoch" if va else "no", save_total_limit=1, load_best_model_at_end=bool(va),
        metric_for_best_model="pr_auc_macro", greater_is_better=True, logging_steps=50, report_to="none", disable_tqdm=True,
        fp16=torch.cuda.is_available(), seed=SEED, label_names=["labels"])
    trainer = BCETrainer(model=model, args=args, train_dataset=tr, eval_dataset=va,
                         data_collator=DataCollatorWithPadding(tok), compute_metrics=cm if va else None,
                         callbacks=[EarlyStoppingCallback(early_stopping_patience=2)] if va else [])
    trainer.pos_weight = class_pos_weight(train_rows)
    trainer.pair_w, trainer.pad_id = cfg.get("pair_w", 0.0), tok.pad_token_id
    trainer.pairs = build_pairs(train_rows, tok) if trainer.pair_w > 0 else []
    print(f"[{tag}] pairwise: {len(trainer.pairs)} pairs, weight {trainer.pair_w}", flush=True)
    print(f"[{tag}] pos_weight:", dict(zip(CLASSES, [round(w, 2) for w in trainer.pos_weight])), flush=True)
    t0 = time.time(); trainer.train()
    hist = [h for h in trainer.state.log_history if "eval_pr_auc_macro" in h]
    best_ep = max(hist, key=lambda h: h["eval_pr_auc_macro"])["epoch"] if hist else ep
    S = row_scores(trainer.predict(va).predictions, va) if va else None
    # checkpoints are only needed during training (best epoch is already loaded); Kaggle uploads
    # everything left in /kaggle/working at the end, and large leftovers can stall that step
    shutil.rmtree(f"{OUT}/ckpt/{tag}", ignore_errors=True)
    info = dict(tag=tag, train_rows=len(train_rows), train_windows=len(tr), best_epoch=best_ep,
                minutes=round((time.time() - t0) / 60, 1), history=hist,
                trainable=sum(p.numel() for p in model.parameters() if p.requires_grad))
    return trainer, tok, model, S, info

def score(trainer, tok, rows):
    ds = WindowDataset(rows, tok, train=False)
    return row_scores(trainer.predict(ds).predictions, ds)

def free(*objs):
    for o in objs: del o
    gc.collect(); torch.cuda.empty_cache()

# ---------------------------------------------------------------------------- stages
if STAGE == "sweep":
    results = []
    for cfg in CONFIGS:
        tr, va = split_rows(VAL_FOLD, cfg, SEED)
        print(f"\n=== {cfg['name']}: train {len(tr)} rows, val {len(va)} rows (fold {VAL_FOLD})")
        trainer, tok, model, S, info = train_one(cfg, tr, va, cfg["name"])
        thr = tune_threshold(va, S)
        m = metrics(va, S, thr)
        m["pair_accuracy"], m["pairs"] = pair_accuracy(va, S)
        fl, rv = class_thresholds(va, S)
        m["at_fail_fold"] = {k: v for k, v in metrics(va, calibrate(S, fl, rv), FAIL_CAL).items() if k != "per_class"}
        results.append(dict(config=cfg, **info, val=m))
        print(f">>> {cfg['name']}: macro PR-AUC {m['pr_auc_macro']}  any PR-AUC {m.get('any_pr_auc')}  "
              f"@{thr}: recall {m['recall']} precision {m['precision']} ordinary-flag {m.get('ordinary_flag_rate')} "
              f"top-class {m['top_class_correct']} pair-acc {m['pair_accuracy']} ({info['minutes']} min)")
        print("    per class:", {c: v["pr_auc"] for c, v in m["per_class"].items()})
        json.dump(results, open(f"{OUT}/sweep_results.json", "w"), indent=1, default=float)
        free(trainer, model)
    # winner: best macro PR-AUC; within 0.01 of it, lowest ordinary-code flag rate
    best = max(r["val"]["pr_auc_macro"] for r in results)
    tied = [r for r in results if r["val"]["pr_auc_macro"] >= best - 0.01]
    win = min(tied, key=lambda r: (r["val"].get("ordinary_flag_rate", 1), -r["val"]["pr_auc_macro"]))
    print("\nSWEEP SUMMARY (validation fold only; no test data used)")
    for r in sorted(results, key=lambda r: -r["val"]["pr_auc_macro"]):
        v = r["val"]
        print(f"  {r['config']['name']:14s} macro {v['pr_auc_macro']:.4f}  any {v.get('any_pr_auc', 0):.4f}  "
              f"recall {v['recall']:.3f}  prec {v['precision']:.3f}  ordinary-flag {v.get('ordinary_flag_rate', 0):.4f}")
    print("WINNER:", win["config"]["name"])
    json.dump({"winner": win["config"]["name"], "results": results}, open(f"{OUT}/sweep_results.json", "w"),
              indent=1, default=float)

elif STAGE == "final":
    cfg = next(c for c in CONFIGS if c["name"] == FINAL_CONFIG)
    folds = sorted({r["fold"] for r in pool})
    oof_rows, oof_S, cv, epochs = [], [], [], []
    for f in folds:
        tr, va = split_rows(f, cfg, SEED)
        trainer, tok, model, S, info = train_one(cfg, tr, va, f"cv{f}")
        m = metrics(va, S, tune_threshold(va, S))
        m["pair_accuracy"], m["pairs"] = pair_accuracy(va, S)
        cv.append(dict(fold=f, **info, val=m)); epochs.append(info["best_epoch"])
        oof_rows += va; oof_S.append(S)
        print(f">>> fold {f}: macro {m['pr_auc_macro']} recall {m['recall']} precision {m['precision']} "
              f"ordinary-flag {m.get('ordinary_flag_rate')}")
        json.dump(cv, open(f"{OUT}/cv_progress.json", "w"), indent=1, default=float)   # survives a later crash
        free(trainer, model)
    oof_S = np.vstack(oof_S)
    json.dump([{"id": r["id"], "kind": kind(r), "labels": dict(zip(CLASSES, lab_vec(r))),
                "scores": dict(zip(CLASSES, map(float, oof_S[i])))} for i, r in enumerate(oof_rows)],
              open(f"{OUT}/oof_scores.json", "w"))
    # Per-class thresholds (raw sigmoid scale), tuned on out-of-fold scores only. A single shared
    # threshold suited cmdi (scores ~0.98) and missed the other classes (scores 0.3-0.6).
    thr_fail, thr_review = class_thresholds(oof_rows, oof_S)
    print("per-class raw thresholds  fail:", thr_fail, " review:", thr_review)
    oof_C = calibrate(oof_S, thr_fail, thr_review)       # marketplace scale: review 0.40, fail 0.75
    keys = ["pr_auc_macro", "any_pr_auc", "recall", "precision", "ordinary_flag_rate", "literal_flag_rate", "pair_accuracy"]
    cv_summary = {k: (round(float(np.mean([c["val"][k] for c in cv if k in c["val"]])), 4),
                      round(float(np.std([c["val"][k] for c in cv if k in c["val"]])), 4)) for k in keys}
    print("CV mean/std:", cv_summary)

    n_ep = max(1, int(round(float(np.mean(epochs)))))
    tr, _ = split_rows(None, cfg, SEED)
    trainer, tok, model, _, info = train_one(cfg, tr, [], "final", epochs=n_ep)
    report = {"config": cfg, "classes": CLASSES, "cv": cv, "cv_summary": cv_summary,
              "thresholds_raw": {"fail": thr_fail, "review": thr_review},
              "marketplace_thresholds": {"review": REVIEW_CAL, "fail": FAIL_CAL},
              "oof_at_fail": metrics(oof_rows, oof_C, FAIL_CAL), "oof_at_review": metrics(oof_rows, oof_C, REVIEW_CAL),
              "oof_pair_accuracy": pair_accuracy(oof_rows, oof_S), "data_version": "v8.3",
              "final_train": info, "tests": {}}
    preds = {}
    for name, rows in tests.items():
        if not rows: continue
        S = score(trainer, tok, rows); C = calibrate(S, thr_fail, thr_review)
        report["tests"][name] = {"at_fail": metrics(rows, C, FAIL_CAL), "at_review": metrics(rows, C, REVIEW_CAL)}
        if name == "test_mcp_new":   # per repo, so one big repo can't hide failures elsewhere
            by = collections.defaultdict(list)
            for i, r in enumerate(rows): by[r["repo"]].append(i)
            report["tests"][name]["per_repo"] = {
                repo: {"n": len(ix), "vuln": sum(rows[i]["label"] for i in ix),
                       "caught_fail": int(sum(1 for i in ix if rows[i]["label"] == 1 and C[i].max() >= FAIL_CAL)),
                       "caught_review": int(sum(1 for i in ix if rows[i]["label"] == 1 and C[i].max() >= REVIEW_CAL)),
                       "false_alarms_fail": int(sum(1 for i in ix if rows[i]["label"] == 0 and C[i].max() >= FAIL_CAL)),
                       "false_alarms_review": int(sum(1 for i in ix if rows[i]["label"] == 0 and C[i].max() >= REVIEW_CAL))}
                for repo, ix in by.items()}
        preds[name] = [{"id": r["id"], "label": r["label"], "labels": r["labels"],
                        "scores": dict(zip(CLASSES, map(float, S[i]))),
                        "calibrated": dict(zip(CLASSES, map(float, C[i])))} for i, r in enumerate(rows)]
        print(f"TEST {name}:", json.dumps({k: {kk: vv for kk, vv in v.items() if kk != "per_class"}
                                           for k, v in report["tests"][name].items() if k != "per_repo"}))
    if wild:
        S = score(trainer, tok, wild); C = calibrate(S, thr_fail, thr_review)
        a = C.max(1)
        report["wild"] = {"n": len(wild),
                          "flag_rate_at_fail": round(float(np.mean(a >= FAIL_CAL)), 4),
                          "flag_rate_at_review": round(float(np.mean(a >= REVIEW_CAL)), 4),
                          "by_api_use": {k: {"n": sum(1 for r in wild if r.get("api_use") == k),
                                             "fail": round(float(np.mean([a[i] >= FAIL_CAL for i, r in enumerate(wild) if r.get("api_use") == k] or [0])), 4),
                                             "review": round(float(np.mean([a[i] >= REVIEW_CAL for i, r in enumerate(wild) if r.get("api_use") == k] or [0])), 4)}
                                         for k in ("risky", "risky_literal", "ordinary")},
                          # end-to-end view: a repo's verdict is its highest-scoring function
                          "repo_level": repo_level(wild, a),
                          "top_flagged": sorted([{"id": r["id"], "repo": r["repo"], "func": r.get("func_name"),
                                                  "url": r.get("provenance_url"), "score": float(a[i]),
                                                  "class": CLASSES[int(C[i].argmax())]}
                                                 for i, r in enumerate(wild)], key=lambda x: -x["score"])[:200]}
        json.dump([{"id": r["id"], "api_use": r.get("api_use"), "scores": dict(zip(CLASSES, map(float, S[i])))}
                   for i, r in enumerate(wild)], open(f"{OUT}/wild_scores.json", "w"))
        print("WILD:", {k: v for k, v in report["wild"].items() if k != "top_flagged"})
    model.save_pretrained(f"{OUT}/model_b_v8"); tok.save_pretrained(f"{OUT}/model_b_v8")
    json.dump({"classes": CLASSES, "thresholds_raw": {"fail": thr_fail, "review": thr_review},
               "marketplace_thresholds": {"review": REVIEW_CAL, "fail": FAIL_CAL},
               "win": WIN, "stride": STRIDE, "max_eval_windows": MAX_EVAL_WIN, "config": cfg, "data_version": "v8.3"},
              open(f"{OUT}/model_b_v8/model_b_config.json", "w"), indent=1, default=float)
    json.dump(report, open(f"{OUT}/final_report.json", "w"), indent=1, default=float)
    json.dump(preds, open(f"{OUT}/test_predictions.json", "w"), indent=1)
    print("saved model_b_v8/, final_report.json, test_predictions.json")
