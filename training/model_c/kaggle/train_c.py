#!/usr/bin/env python3
"""Phase 3b: train, cross-validate and calibrate Model C on a Kaggle T4.

  python train_c.py --data /kaggle/input/model-c-data --code /kaggle/input/model-c-code \
                    --out /kaggle/working/model_c_v1 --stage all

Stages, in the order the plan fixes them (`handoff/FINAL1_PLAN.md` 3b):

  sweep      fold 0 held out; lr {2e-5, 3e-5} x epochs {2, 3}; pick by PR-AUC averaged with
             recall at 5% false-positive rate
  cv         3-fold cross-validation with the chosen setting, keeping every out-of-fold score
  calibrate  temperature on the out-of-fold logits, then t_c for confirm precision >= 0.90 and
             t_r for reject NPV >= 0.90
  final      retrain on all three folds and write model_c_v1/ with the fitted thresholds
  test       score the locked test ONCE and write test_predictions.json
  ablation   the same pipeline with the analyzer score in the input, to show what C gains by not
             being told

Two things here are not free choices, they are required for the service to agree with this script:

**Windowing and pooling.** `model_c_service/model_c.py` windows with `textprep.windows(ids,
max_len - 2, stride, max_windows)`, wraps each window in [CLS]/[SEP], and takes the **maximum**
logit over an example's windows. Training does the same -- the loss is computed on the pooled
logit, not per window. Training on windows independently would be easier and wrong: it would label
a benign window of a vulnerable function as vulnerable, and the model served would not be the model
trained.

**Temperature applies to the logit.** The service computes `sigmoid(logit / T)`. Fitting a
temperature on probabilities instead would produce a number that means something different in the
two places, and `parity_check.py` compares to 1e-3.

The input text comes from the repository's own `textprep.build_input`, imported from `--code`, not
reimplemented. Anti-bias rule 1 lives in that one function; a second copy here would be free to
drift and nothing would notice.
"""
import argparse
import hashlib
import json
import math
import os
import random
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

# Kaggle runs a script kernel with no arguments at all, so every path has to have a default that
# is right there. Locally the flags still override. Getting this wrong costs a whole kernel run:
# argparse exits before the first log line and the session is spent.
KAGGLE_DATA = Path("/kaggle/input/model-c-data")
KAGGLE_OUT = Path("/kaggle/working/model_c_v1")

# Rows per split for a smoke run, 0 for the real thing.
SMOKE_ROWS = 0

# Before the real work, train on a handful of rows and score them. The training loop cannot be
# exercised without a GPU, so on Kaggle this is the first time it ever executes -- and a GPU queue
# wait means a separate smoke kernel costs two queue waits instead of one. Doing it inside the real
# run costs about two minutes and turns "the session died after the sweep" into "the session told
# me in minute two". Set to 0 to skip.
PREFLIGHT_ROWS = 12

SEED = 20261203
# The same pin as model_c_service/requirements.txt, and for the same reason: parity_check.py
# compares local CPU scores to this run's at 1e-3, and a tokenizer or modelling change across
# majors is far more than enough to break that. Move this and the service's pin together, never one
# alone. Measured on the Kaggle T4 image by the model-c-env-check kernel, 2026-12-03.
REQUIRED_TRANSFORMERS = "5.20.2"
def _env_int(name, default):
    """A batching constant, overridable from the environment.

    These exist so a smaller card can be given less to hold without editing this file. Editing it
    would mean the weights were produced by code that is not the code in the repository, and the
    override is recorded in final_report.json so the run stays traceable to a file either way.

    Only the two memory knobs are overridable. GRAD_ACCUM_EXAMPLES deliberately is not: it is the
    effective batch size, so it sets the optimiser step and, through `per_epoch`, the OneCycleLR
    schedule. Changing it changes the model. SUBGROUP_EXAMPLES changes only how much is held live
    at once, because each sub-group's loss is scaled by len(sub)/len(chunk) before backward, so the
    accumulated gradient is the same whatever the sub-group size."""
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = int(raw)
    except ValueError:
        sys.exit(f"{name}={raw!r} is not an integer")
    if value < 1:
        sys.exit(f"{name} must be at least 1, got {value}")
    return value


BATCH_WINDOWS = 16          # windows per forward pass, not examples; a T4 holds this at 1024 tokens
EVAL_BATCH_WINDOWS = _env_int("MODEL_C_EVAL_BATCH_WINDOWS", 32)
GRAD_ACCUM_EXAMPLES = 8
# Examples whose graphs are live at once. An example can hold up to max_windows windows of max_len
# tokens, so 8 at a time is up to 32 x 1,024 of ModernBERT activations retained until backward --
# close to a 15.6 GB T4's limit. Two keeps it bounded, and the optimiser step is identical because
# the sub-group losses are scaled to average over the whole chunk.
SUBGROUP_EXAMPLES = _env_int("MODEL_C_SUBGROUP_EXAMPLES", 2)
LR_GRID = (2e-5, 3e-5)
EPOCH_GRID = (2, 3)
TARGET_CONFIRM_PRECISION = 0.90
TARGET_REJECT_NPV = 0.90
FPR_FOR_RECALL = 0.05
ECE_BINS = 10


def log(*a):
    print(f"[{time.strftime('%H:%M:%S')}]", *a, flush=True)


KAGGLE_INPUT = Path("/kaggle/input")


def resolve_dir(flag, preferred, marker):
    """Find the directory holding `marker`, by contents rather than by name.

    Version 1 of the kernel died after 1.06 seconds on `--data is not a directory:
    /kaggle/input/model-c-data`, with the dataset listed in the kernel's own `dataset_sources` and
    `kaggle datasets status` reporting `ready`. A dataset created and a kernel pushed in the same
    breath can come out of the queue with nothing mounted, because the dataset was still being
    processed when the kernel was pushed.

    Two things follow. Looking for the file actually needed survives a dataset that mounted under
    another name, which a hardcoded path cannot. And when it genuinely is not there, the error
    lists what *is* under /kaggle/input: "attach the dataset to the kernel" is useless advice when
    the metadata already says it is attached, and a wrong diagnosis here costs another queue wait
    to disprove."""
    p = Path(preferred)
    if (p / marker).is_file():
        return p

    found = sorted(d for d in KAGGLE_INPUT.iterdir()
                   if d.is_dir() and (d / marker).is_file()) if KAGGLE_INPUT.is_dir() else []
    if len(found) == 1:
        log(f"{flag}: {marker} is not in {p}, found it in {found[0]}")
        return found[0]

    why = [f"{flag}: found no directory holding {marker}", f"  looked in {p}"]
    if len(found) > 1:
        why.append(f"  {len(found)} candidates, so it is ambiguous -- pass {flag} explicitly: "
                   + ", ".join(str(d) for d in found))
    elif KAGGLE_INPUT.is_dir():
        mounted = sorted(d.name for d in KAGGLE_INPUT.iterdir())
        why.append(f"  {KAGGLE_INPUT} holds {mounted if mounted else 'nothing'}")
        why.append("  if that is empty, the dataset did not mount: check `kaggle datasets status`"
                   " says ready, then re-push the kernel alone (push.py --kernel-only)")
    else:
        why.append(f"  {KAGGLE_INPUT} does not exist, so this is not a Kaggle kernel -- pass "
                   f"{flag} explicitly")
    sys.exit("\n".join(why))


def ensure_transformers(required=REQUIRED_TRANSFORMERS):
    """Install the pinned transformers before anything imports it.

    Called as the first thing in main(), because the pin is only honoured if it is in place before
    the first import -- installing afterwards leaves the already-imported module in memory and the
    run would train on one version while the config claims another. Nothing in this module imports
    transformers at the top level, which is what makes that orderable."""
    import importlib.metadata as md
    import subprocess
    try:
        if md.version("transformers") == required:
            log(f"transformers {required} already present")
            return
        log(f"transformers {md.version('transformers')} found, pinning to {required}")
    except md.PackageNotFoundError:
        log(f"transformers not installed, installing {required}")
    subprocess.check_call([sys.executable, "-m", "pip", "install", "-q",
                           f"transformers=={required}"])
    got = md.version("transformers")
    if got != required:
        sys.exit(f"transformers is {got} after installing {required}; refusing to train, because "
                 "the parity check would compare scores from two different libraries")


# --------------------------------------------------------------------------- data

def read_jsonl(path):
    rows = []
    with Path(path).open(encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if line.strip():
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError as e:
                    sys.exit(f"{path}:{n}: {e}")
    return rows


def build_texts(rows, textprep, include_score=False):
    """One input string per row.

    When the builder has already written `text` -- which it does -- that exact string is used.
    `model_c_service/release.py` reads the same field to build the parity fixture, so the string
    compared at 1e-3 is byte-for-byte the one trained on. Rebuilding it here would introduce a
    second path that can drift. The ablation is the exception: it needs a different input, with the
    analyzer score in it, so it goes through the formatter."""
    if not include_score and all(r.get("text") for r in rows):
        return [r["text"] for r in rows]
    # The bundle and finding shapes are the builder's `as_bundle`, imported rather than rebuilt.
    # Every field name in them is one textprep looks up and silently returns nothing for if it is
    # wrong -- `location.file` not `path`, `function` as a line span not a name, `input_schema` not
    # `inputSchema`. A second copy here is a second chance to get them wrong, and the symptom is a
    # row whose evidence is empty, which trains fine and teaches the threat name.
    from build_c_dataset import as_bundle
    texts = []
    for row in rows:
        bundle, finding = as_bundle(row, score=row.get("analyzer_score") if include_score else None)
        built = textprep.build_input(finding, bundle, include_score=include_score)
        text = built["text"]
        if built["notes"]:
            raise SystemExit(
                "textprep.build_input could not format a row cleanly: "
                f"{built['notes']}\n  row {row['id'][:12]} kind={row['kind']}")
        texts.append(text)
    return texts


# ------------------------------------------------------------------------ batching

def windows_for(texts, tok, cfg, max_windows=None):
    """[[token id lists]] -- the windows of each text, exactly as the service cuts them."""
    import textprep
    out = []
    for t in texts:
        ids = tok(t, add_special_tokens=False, truncation=False)["input_ids"] or [tok.unk_token_id]
        wins, _dropped = textprep.windows(ids, cfg["max_len"] - 2, cfg["stride"],
                                          max_windows or cfg["max_windows"])
        out.append([[tok.cls_token_id] + w + [tok.sep_token_id] for w in wins])
    return out


def pad_batch(items, pad_id, torch):
    width = max(len(x) for x in items)
    ids = torch.tensor([x + [pad_id] * (width - len(x)) for x in items])
    att = torch.tensor([[1] * len(x) + [0] * (width - len(x)) for x in items])
    return ids, att


def pooled_logits(model, tok, window_sets, torch, device, batch_windows, grad=False):
    """Max logit per example, over that example's windows.

    Every window of every example in the call goes through in flat batches and is then scattered
    back to its owner, so one example with four windows and three with one are not four separate
    forward passes."""
    flat, owner = [], []
    for i, wins in enumerate(window_sets):
        for w in wins:
            flat.append(w)
            owner.append(i)
    if not flat:
        return torch.zeros(len(window_sets), device=device)

    # Collect each example's window logits and then stack-and-max, rather than writing them one at
    # a time into a pre-filled tensor with `pooled[j] = maximum(pooled[j], col[k])`. That version
    # did repeated in-place index assignment into a tensor created with requires_grad=False and
    # then relied on autograd to thread gradients back through every one of those writes -- which
    # is fragile in a way that shows up as a runtime autograd error on the GPU, not here.
    # `torch.stack(...).max()` is one recorded op per example and obviously correct.
    per_example = [[] for _ in window_sets]
    ctx = torch.enable_grad() if grad else torch.no_grad()
    with ctx:
        for b in range(0, len(flat), batch_windows):
            ids, att = pad_batch(flat[b:b + batch_windows], tok.pad_token_id, torch)
            logits = model(input_ids=ids.to(device), attention_mask=att.to(device)).logits.float()
            col = logits[:, -1] if logits.shape[-1] > 1 else logits[:, 0]
            for k in range(col.shape[0]):
                per_example[owner[b + k]].append(col[k])
    return torch.stack([torch.stack(vals).max() if vals
                        else torch.zeros((), device=device) for vals in per_example])


# -------------------------------------------------------------------------- metrics

def pr_auc(labels, scores):
    """Average precision. Written out so the kernel needs no sklearn pin."""
    order = sorted(range(len(scores)), key=lambda i: -scores[i])
    positives = sum(labels)
    if positives == 0:
        return 0.0
    tp = fp = 0
    total, last_recall = 0.0, 0.0
    for i in order:
        if labels[i]:
            tp += 1
        else:
            fp += 1
        recall = tp / positives
        precision = tp / (tp + fp)
        total += precision * (recall - last_recall)
        last_recall = recall
    return total


def roc_auc(labels, scores):
    pos = [s for s, y in zip(scores, labels) if y]
    neg = [s for s, y in zip(scores, labels) if not y]
    if not pos or not neg:
        return 0.0
    order = sorted(range(len(scores)), key=lambda i: scores[i])
    ranks, i = [0.0] * len(scores), 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and scores[order[j + 1]] == scores[order[i]]:
            j += 1
        avg = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[order[k]] = avg
        i = j + 1
    rank_sum = sum(r for r, y in zip(ranks, labels) if y)
    n1, n0 = len(pos), len(neg)
    return (rank_sum - n1 * (n1 + 1) / 2.0) / (n1 * n0)


def recall_at_fpr(labels, scores, max_fpr):
    """Highest recall reachable without exceeding `max_fpr`."""
    negatives = len(labels) - sum(labels)
    positives = sum(labels)
    if not positives or not negatives:
        return 0.0
    order = sorted(range(len(scores)), key=lambda i: -scores[i])
    tp = fp = 0
    best = 0.0
    for i in order:
        if labels[i]:
            tp += 1
        else:
            fp += 1
        if fp / negatives <= max_fpr:
            best = max(best, tp / positives)
        else:
            break
    return best


def ece(labels, probs, bins=ECE_BINS):
    """Expected calibration error, equal-width bins."""
    if not labels:
        return 0.0
    total = 0.0
    for b in range(bins):
        lo, hi = b / bins, (b + 1) / bins
        idx = [i for i, p in enumerate(probs) if (p > lo or b == 0) and p <= hi]
        if not idx:
            continue
        conf = sum(probs[i] for i in idx) / len(idx)
        acc = sum(labels[i] for i in idx) / len(idx)
        total += (len(idx) / len(labels)) * abs(conf - acc)
    return total


def fit_temperature(labels, logits):
    """One scalar T minimising NLL of sigmoid(logit / T). Ternary search on a convex-enough range."""
    def nll(t):
        total = 0.0
        for y, z in zip(labels, logits):
            v = max(-60.0, min(60.0, z / t))
            p = 1.0 / (1.0 + math.exp(-v))
            p = min(max(p, 1e-12), 1 - 1e-12)
            total -= y * math.log(p) + (1 - y) * math.log(1 - p)
        return total / max(1, len(labels))

    lo, hi = 0.05, 10.0
    for _ in range(80):
        m1 = lo + (hi - lo) / 3
        m2 = hi - (hi - lo) / 3
        if nll(m1) < nll(m2):
            hi = m2
        else:
            lo = m1
    t = (lo + hi) / 2
    return t, nll(t), nll(1.0)


def probs_from(logits, t):
    return [1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, z / t)))) for z in logits]


def choose_t_c(labels, probs, target=TARGET_CONFIRM_PRECISION):
    """Lowest threshold whose confirm precision still reaches the target.

    Lowest, not any: a higher threshold also meets it but confirms less, and the uncertain rate is
    work pushed back onto the reviewer. If no threshold reaches the target the caller is told, and
    the gate in the brief applies -- stop and escalate, do not lower the target."""
    candidates = sorted(set(round(p, 4) for p in probs), reverse=True)
    best = None
    for t in candidates:
        confirmed = [y for y, p in zip(labels, probs) if p >= t]
        if len(confirmed) < 20:
            continue
        precision = sum(confirmed) / len(confirmed)
        if precision >= target:
            best = (t, precision, len(confirmed))
    return best


def choose_t_r(labels, probs, target=TARGET_REJECT_NPV):
    """Highest threshold whose reject NPV still reaches the target (NPV = share of rejects that
    really were false positives)."""
    candidates = sorted(set(round(p, 4) for p in probs))
    best = None
    for t in candidates:
        rejected = [y for y, p in zip(labels, probs) if p <= t]
        if len(rejected) < 20:
            continue
        npv = sum(1 for y in rejected if y == 0) / len(rejected)
        if npv >= target:
            best = (t, npv, len(rejected))
    return best


def reconcile_thresholds(t_c, t_r, probs):
    """Keep 0 <= t_r < t_c <= 1 when both criteria hold over the same stretch of scores.

    choose_t_c pushes the confirm threshold as low as precision allows; choose_t_r pushes the
    reject threshold as high as NPV allows. Nothing couples them, and on a weak model nothing has
    to -- the 200-row smoke run returned t_c 0.6459 and t_r 0.1763, far apart, with a wide
    uncertain band between them. On the full 8,069 out-of-fold scores they crossed: t_c 0.5255
    came out BELOW t_r 0.6109. Not because either target was unreachable -- both were met -- but
    because the model separates the classes well enough that confirm precision >= 0.90 and reject
    NPV >= 0.90 both hold right through the middle of the range, so each threshold marched past
    the other into its territory.

    A crossed pair is worse than useless. decisions() tests confirm first, so the overlap is
    silently resolved as confirm, "uncertain" is never returned at all, and 318 rows that are a
    coin flip (53.8% positive) would have been reported as confirmed findings. The service's own
    validator rejects the config outright, which is the only reason this surfaced.

    The overlap is itself the answer. Every score inside it satisfies the confirm criterion and
    the reject criterion simultaneously, which is the definition of uncertain, so the fix is to
    make the overlap the uncertain band: the confirm threshold becomes its top and the reject
    threshold its bottom. Both achieved metrics can only improve, because each decision set loses
    exactly its most ambiguous edge -- here confirm precision rose 0.9004 -> 0.9308 and reject NPV
    0.9352 -> 0.9352 over 3,799 and 3,952 rows. Nothing is refitted and no target is lowered; the
    thresholds are post-hoc on the out-of-fold scores, so this costs no training."""
    if t_r < t_c:
        return t_c, t_r, None                      # disjoint already: the ordinary case
    overlap = {"crossed": True, "fitted_t_c": t_c, "fitted_t_r": t_r,
               "band": [t_c, t_r], "rule": "overlap becomes the uncertain band (t_c, t_r swapped)"}
    new_c, new_r = t_r, t_c
    if not new_r < new_c:
        # Equal thresholds: a single point satisfies both and the band would have zero width, so
        # step the reject threshold down to the next score below it. Refuse rather than guess if
        # there is none, because a band that cannot exist is a result, not a rounding problem.
        below = sorted({round(p, 4) for p in probs if round(p, 4) < new_c})
        if not below:
            sys.exit(f"thresholds coincide at {new_c} and no score falls below it, so no "
                     "uncertain band exists. Report this rather than inventing one.")
        new_r = below[-1]
        overlap["rule"] += "; zero-width band widened to the next score below"
    overlap["t_c"], overlap["t_r"] = new_c, new_r
    return new_c, new_r, overlap


def decisions(probs, t_c, t_r):
    return ["confirm" if p >= t_c else "reject" if p <= t_r else "uncertain" for p in probs]


def report_block(rows, labels, probs, t_c, t_r):
    """Everything RESULTS_model_c_v1.md needs, overall and sliced."""
    out = {
        "n": len(labels), "positives": sum(labels),
        "pr_auc": round(pr_auc(labels, probs), 4),
        "roc_auc": round(roc_auc(labels, probs), 4),
        "recall_at_5pct_fpr": round(recall_at_fpr(labels, probs, FPR_FOR_RECALL), 4),
        "ece": round(ece(labels, probs), 4),
    }
    dec = decisions(probs, t_c, t_r)
    conf = [labels[i] for i, d in enumerate(dec) if d == "confirm"]
    rej = [labels[i] for i, d in enumerate(dec) if d == "reject"]
    out["confirm_n"] = len(conf)
    out["confirm_precision"] = round(sum(conf) / len(conf), 4) if conf else None
    out["reject_n"] = len(rej)
    out["reject_npv"] = round(sum(1 for y in rej if y == 0) / len(rej), 4) if rej else None
    out["uncertain_rate"] = round(dec.count("uncertain") / len(dec), 4) if dec else None

    def slice_by(key):
        groups = defaultdict(lambda: ([], []))
        for row, y, p in zip(rows, labels, probs):
            k = row.get(key) or "unknown"
            groups[k][0].append(y)
            groups[k][1].append(p)
        got = {}
        for k, (ys, ps) in sorted(groups.items()):
            d = decisions(ps, t_c, t_r)
            c = [ys[i] for i, x in enumerate(d) if x == "confirm"]
            r = [ys[i] for i, x in enumerate(d) if x == "reject"]
            got[k] = {
                "n": len(ys), "positives": sum(ys),
                "pr_auc": round(pr_auc(ys, ps), 4),
                "confirm_precision": round(sum(c) / len(c), 4) if c else None,
                "reject_npv": round(sum(1 for y in r if y == 0) / len(r), 4) if r else None,
                "uncertain_rate": round(d.count("uncertain") / len(d), 4),
            }
        return got

    out["by_threat"] = slice_by("threat")
    out["by_language"] = slice_by("language")
    out["by_kind"] = slice_by("kind")
    out["by_source"] = slice_by("source")
    return out


def baselines(rows, labels, probs, t_c, t_r):
    """The two the plan names, so the headline number has something to beat.

    "Always agree with the analyzer" is the one that matters: every row in this dataset is a claim
    an analyzer made, so agreeing always means confirming always. A Model C that cannot beat it is
    not adding anything, however good its accuracy looks."""
    n = len(labels)
    agree_precision = sum(labels) / n if n else None
    dec = decisions(probs, t_c, t_r)
    source_fp = [i for i, y in enumerate(labels) if y == 0]
    disagreement = (sum(1 for i in source_fp if dec[i] == "reject") / len(source_fp)
                    if source_fp else None)
    return {
        "always_agree_with_analyzer": {
            "confirm_precision": round(agree_precision, 4) if agree_precision else None,
            "uncertain_rate": 0.0, "note": "confirms every finding; precision is the base rate",
        },
        "always_uncertain": {"confirm_precision": None, "uncertain_rate": 1.0,
                             "note": "never decides; leaves the whole queue to the reviewer"},
        "model_c_disagreement_on_analyzer_false_positives": (
            round(disagreement, 4) if disagreement is not None else None),
        "disagreement_note": ("share of true false positives Model C actually rejects. High "
                              "accuracy with low disagreement means it is rubber-stamping the "
                              "analyzer and is worthless -- fyp/ownership/mustafa.md section 3 "
                              "names this as the failure to watch first"),
    }


# -------------------------------------------------------------------------- training

def set_seed(seed=SEED):
    import numpy as np
    import torch
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    torch.cuda.manual_seed_all(seed)
    torch.use_deterministic_algorithms(True, warn_only=True)
    os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")


def fresh_model(cfg, device):
    from transformers import AutoModelForSequenceClassification
    model = AutoModelForSequenceClassification.from_pretrained(
        cfg["backbone"], num_labels=1)       # one logit, so serving reads logits[:, 0]
    return model.to(device)


def train_once(train_rows, val_rows, cfg, tok, lr, epochs, device, textprep,
               include_score=False):
    """Train on `train_rows`, return (model, val logits). Loss is on the pooled logit."""
    import torch
    set_seed()
    model = fresh_model(cfg, device)
    train_texts = build_texts(train_rows, textprep, include_score)
    train_windows = windows_for(train_texts, tok, cfg)
    labels = [float(r["label"]) for r in train_rows]

    optim = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=0.01)
    # Ceiling, not floor: the loop below steps once per chunk and the last chunk is usually short,
    # so a floor leaves the scheduler short of the real step count and the final steps run at the
    # end-of-schedule learning rate.
    per_epoch = -(-len(train_rows) // GRAD_ACCUM_EXAMPLES)
    steps = max(1, per_epoch * epochs)
    sched = torch.optim.lr_scheduler.OneCycleLR(optim, max_lr=lr, total_steps=steps,
                                                pct_start=0.1, anneal_strategy="linear")
    loss_fn = torch.nn.BCEWithLogitsLoss()
    order = list(range(len(train_rows)))
    rng = random.Random(SEED)
    done = 0

    for epoch in range(epochs):
        model.train()
        rng.shuffle(order)
        running = 0.0
        for b in range(0, len(order), GRAD_ACCUM_EXAMPLES):
            chunk = order[b:b + GRAD_ACCUM_EXAMPLES]
            optim.zero_grad(set_to_none=True)
            # Real gradient accumulation, in sub-groups. The previous version built the graph for
            # all 8 examples -- up to 32 windows of 1,024 tokens -- and called backward once, so
            # every window's activations stayed live until then. On a 15.6 GB T4 that is close to
            # the limit and fails as an out-of-memory error minutes into a run, which is an
            # expensive way to find out. Backward per sub-group frees each graph as it goes; the
            # optimiser step is unchanged because the losses are scaled to average over the chunk.
            total = 0.0
            for s in range(0, len(chunk), SUBGROUP_EXAMPLES):
                sub = chunk[s:s + SUBGROUP_EXAMPLES]
                pooled = pooled_logits(model, tok, [train_windows[i] for i in sub], torch, device,
                                       BATCH_WINDOWS, grad=True)
                y = torch.tensor([labels[i] for i in sub], device=device)
                loss = loss_fn(pooled, y) * (len(sub) / len(chunk))
                loss.backward()
                total += float(loss)
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optim.step()
            if done < steps:
                sched.step()
                done += 1
            running += total
        log(f"    epoch {epoch + 1}/{epochs} loss {running / max(1, per_epoch):.4f}")

    val_logits = predict(model, val_rows, cfg, tok, device, textprep, include_score)
    return model, val_logits


def predict(model, rows, cfg, tok, device, textprep, include_score=False):
    import torch
    model.eval()
    texts = build_texts(rows, textprep, include_score)
    wins = windows_for(texts, tok, cfg)
    out = []
    for b in range(0, len(rows), 8):
        pooled = pooled_logits(model, tok, wins[b:b + 8], torch, device, EVAL_BATCH_WINDOWS)
        out.extend(float(v) for v in pooled)
    return out


# ------------------------------------------------------------------------------ main

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default=str(KAGGLE_DATA),
                    help="directory holding fold0..2 and test_locked")
    ap.add_argument("--code", default=str(KAGGLE_DATA),
                    help="directory holding textprep.py, so the input format is the service's")
    ap.add_argument("--out", default=str(KAGGLE_OUT))
    ap.add_argument("--stage", default="all",
                    choices=["all", "sweep", "cv", "final", "test", "ablation"])
    ap.add_argument("--lr", type=float, default=None, help="skip the sweep and use this")
    ap.add_argument("--epochs", type=int, default=None)
    ap.add_argument("--preflight", type=int, default=PREFLIGHT_ROWS,
                    help="train on this many rows first to prove the loop runs; 0 to skip")
    ap.add_argument("--max-rows", type=int, default=SMOKE_ROWS,
                    help="smoke test on a slice of each split")
    args = ap.parse_args()

    data_dir = resolve_dir("--data", args.data, "fold0.jsonl")
    code_dir = resolve_dir("--code", args.code, "textprep.py")
    ensure_transformers()
    sys.path.insert(0, str(code_dir.resolve()))
    import textprep
    import torch

    device = "cuda" if torch.cuda.is_available() else "cpu"
    log(f"device {device}; transformers", __import__("transformers").__version__)

    data = data_dir
    folds = [read_jsonl(data / f"fold{k}.jsonl") for k in range(3)]
    locked = read_jsonl(data / "test_locked.jsonl")
    if args.max_rows:
        folds = [f[:args.max_rows] for f in folds]
        locked = locked[:args.max_rows]
    log(f"folds {[len(f) for f in folds]}  locked test {len(locked)}")

    cfg = dict(textprep.DEFAULT_CONFIG)
    cfg["threats"] = sorted({r["threat"] for f in folds for r in f})
    problems = textprep.validate_config(cfg)
    if problems:
        sys.exit("config rejected by the service's own validator: " + "; ".join(problems))

    from transformers import AutoTokenizer
    tok = AutoTokenizer.from_pretrained(cfg["backbone"])
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    report = {"seed": SEED, "backbone": cfg["backbone"], "device": device,
              "transformers": __import__("transformers").__version__,
              "fold_sizes": [len(f) for f in folds], "locked_test_size": len(locked),
              "window": {k: cfg[k] for k in ("max_len", "stride", "max_windows")},
              # Recorded because the two memory knobs are overridable per machine: a 10 GB card
              # cannot hold what a 15.6 GB T4 holds. SUBGROUP_EXAMPLES does not change the
              # gradient, but a report that cannot say what the run was given cannot explain a
              # difference between two runs either.
              "batching": {"grad_accum_examples": GRAD_ACCUM_EXAMPLES,
                           "subgroup_examples": SUBGROUP_EXAMPLES,
                           "batch_windows": BATCH_WINDOWS,
                           "eval_batch_windows": EVAL_BATCH_WINDOWS}}

    # ---- preflight: the whole loop on a handful of rows, before anything expensive
    if args.preflight:
        n = args.preflight
        log(f"preflight: training on {n} rows to prove the loop runs")
        try:
            tiny_train = (folds[1] + folds[2])[:n]
            tiny_val = folds[0][:n]
            model, logits = train_once(tiny_train, tiny_val, cfg, tok, LR_GRID[0], 1, device,
                                       textprep)
            probs = probs_from(logits, 1.0)
            y = [r["label"] for r in tiny_val]
            block = report_block(tiny_val, y, probs, 0.9, 0.1)
            t, _, _ = fit_temperature(y, logits)
            log(f"preflight ok: {len(logits)} scores, pr_auc {block['pr_auc']}, temperature "
                f"{t:.3f}")
            del model
            if device == "cuda":
                torch.cuda.empty_cache()
        except Exception as e:
            import traceback
            traceback.print_exc()
            sys.exit(f"preflight failed, so the real run would have failed the same way: {e}")
        report["preflight"] = {"rows": n, "ok": True}

    # ---- sweep on fold 0
    best = (args.lr, args.epochs)
    if args.stage in ("all", "sweep") and not (args.lr and args.epochs):
        log("sweep: fold 0 held out")
        train = folds[1] + folds[2]
        results = []
        for lr in LR_GRID:
            for epochs in EPOCH_GRID:
                log(f"  lr={lr} epochs={epochs}")
                _m, logits = train_once(train, folds[0], cfg, tok, lr, epochs, device, textprep)
                y = [r["label"] for r in folds[0]]
                p = probs_from(logits, 1.0)
                score = (pr_auc(y, p) + recall_at_fpr(y, p, FPR_FOR_RECALL)) / 2
                results.append({"lr": lr, "epochs": epochs, "selection_score": round(score, 4),
                                "pr_auc": round(pr_auc(y, p), 4),
                                "recall_at_5pct_fpr": round(recall_at_fpr(y, p, FPR_FOR_RECALL), 4)})
                log(f"    {results[-1]}")
        report["sweep"] = results
        winner = max(results, key=lambda r: r["selection_score"])
        best = (winner["lr"], winner["epochs"])
        log(f"sweep winner: lr={best[0]} epochs={best[1]}")
    report["chosen"] = {"lr": best[0], "epochs": best[1]}

    # ---- 3-fold CV, keeping out-of-fold logits
    oof_logits, oof_rows = [], []
    if args.stage in ("all", "cv"):
        for k in range(3):
            log(f"cv fold {k}")
            train = [r for j in range(3) if j != k for r in folds[j]]
            _m, logits = train_once(train, folds[k], cfg, tok, best[0], best[1], device, textprep)
            oof_logits.extend(logits)
            oof_rows.extend(folds[k])
        (out / "oof_scores.json").write_text(json.dumps(
            [{"id": r["id"], "label": r["label"], "logit": z}
             for r, z in zip(oof_rows, oof_logits)], indent=1), encoding="utf-8")
    elif args.stage != "sweep":
        # Resume. The calibration and both thresholds are pure post-processing on the out-of-fold
        # logits, and a finished cv stage has already written them, so a run that died after the
        # cv does not have to repeat it: 1h43m of this run was spent before the crash, and all of
        # it is in this file. Without this branch --stage test and --stage final reach
        # fit_temperature with an empty list.
        saved = out / "oof_scores.json"
        if not saved.is_file():
            sys.exit(f"--stage {args.stage} needs out-of-fold scores and {saved} does not exist. "
                     "Run --stage cv (or all) first.")
        oof = json.loads(saved.read_text(encoding="utf-8"))
        by_id = {r["id"]: r for f in folds for r in f}
        # The file is matched back against the dataset by id, and the labels have to agree. out/
        # is created with exist_ok and never cleared, so a stale oof_scores.json from another
        # dataset would otherwise calibrate this model on someone else's scores.
        unknown = [r["id"] for r in oof if r["id"] not in by_id]
        if unknown:
            sys.exit(f"{saved} holds {len(unknown)} ids that are not in {data} "
                     f"(e.g. {unknown[:3]}): it belongs to a different dataset. Delete it and "
                     "re-run the cv.")
        oof_rows = [by_id[r["id"]] for r in oof]
        oof_logits = [r["logit"] for r in oof]
        disagree = [r["id"] for r, row in zip(oof, oof_rows) if r["label"] != row["label"]]
        if disagree:
            sys.exit(f"{saved} disagrees with {data} on the label of {len(disagree)} rows "
                     f"(e.g. {disagree[:3]}). Delete it and re-run the cv.")
        report["resumed"] = {"oof_scores_from": str(saved), "rows": len(oof_logits),
                             "note": ("the sweep and the 3-fold cv were not re-run; their numbers "
                                      "are in the train.log of the run that wrote oof_scores.json")}
        log(f"resumed {len(oof_logits)} out-of-fold scores from {saved}")

    # ---- calibrate on the out-of-fold scores, never on the locked test
    y_oof = [r["label"] for r in oof_rows]
    temperature, nll_fitted, nll_one = fit_temperature(y_oof, oof_logits)
    p_oof = probs_from(oof_logits, temperature)
    report["calibration"] = {"temperature": round(temperature, 4),
                             "oof_nll_before": round(nll_one, 4),
                             "oof_nll_after": round(nll_fitted, 4),
                             "oof_ece_before": round(ece(y_oof, probs_from(oof_logits, 1.0)), 4),
                             "oof_ece_after": round(ece(y_oof, p_oof), 4)}

    got_c = choose_t_c(y_oof, p_oof)
    got_r = choose_t_r(y_oof, p_oof)
    if not got_c:
        log(f"WARNING: no threshold reaches confirm precision {TARGET_CONFIRM_PRECISION} "
            f"out of fold. Recording the gate failure rather than lowering the target.")
    if not got_r:
        log(f"WARNING: no threshold reaches reject NPV {TARGET_REJECT_NPV} out of fold.")
    t_c = got_c[0] if got_c else 0.99
    t_r = got_r[0] if got_r else 0.01
    t_c, t_r, overlap = reconcile_thresholds(t_c, t_r, p_oof)
    if overlap:
        log(f"the fitted thresholds crossed (t_c {overlap['fitted_t_c']} < t_r "
            f"{overlap['fitted_t_r']}); the overlap is now the uncertain band: t_c {t_c}, "
            f"t_r {t_r}. See reconcile_thresholds -- this must be disclosed in the report.")
    report["thresholds"] = {
        "t_c": t_c, "t_r": t_r,
        "overlap": overlap,
        "t_c_met_target": bool(got_c), "t_r_met_target": bool(got_r),
        "oof_confirm_precision_at_t_c": round(got_c[1], 4) if got_c else None,
        "oof_confirm_n": got_c[2] if got_c else 0,
        "oof_reject_npv_at_t_r": round(got_r[1], 4) if got_r else None,
        "oof_reject_n": got_r[2] if got_r else 0,
    }
    report["out_of_fold"] = report_block(oof_rows, y_oof, p_oof, t_c, t_r)
    report["baselines_out_of_fold"] = baselines(oof_rows, y_oof, p_oof, t_c, t_r)
    log("thresholds " + json.dumps(report["thresholds"]))

    # ---- final model on all three folds
    cfg.update({"temperature": round(temperature, 6), "t_c": t_c, "t_r": t_r})

    # Validated here, before the final fit rather than after it. This run wrote a config whose
    # thresholds crossed, spent 19 minutes training the final model, and only then called the
    # validator -- which raised, so the run ended with weights on disk and no locked test, no
    # final_report.json and no run_env.json. The config is cheap to check and the fit is not.
    problems = textprep.validate_config(cfg)
    if problems:
        sys.exit("the thresholds just fitted are invalid, so the final fit would be wasted: "
                 + "; ".join(problems))

    model = None
    if args.stage in ("all", "final"):
        log("final model on all three folds")
        everything = [r for f in folds for r in f]
        model, _ = train_once(everything, folds[0][:1], cfg, tok, best[0], best[1], device,
                              textprep)
        model.save_pretrained(out)
        tok.save_pretrained(out)

    # Written on every path that got this far, so a resumed run replaces a bad config with a good
    # one. load_config raises on an invalid file, which is the round trip: it proves the service
    # can read back what was just written.
    (out / "model_c_config.json").write_text(json.dumps(cfg, indent=1) + "\n", encoding="utf-8")
    textprep.load_config(out)

    # ---- the locked test, scored once, ever
    if args.stage in ("all", "test"):
        if model is None:
            # Resume: score the saved weights rather than retrain them. num_labels=1
            # to match fresh_model, so serving still reads logits[:, 0].
            from transformers import AutoModelForSequenceClassification
            log(f"resume: loading the final model from {out}")
            model = AutoModelForSequenceClassification.from_pretrained(
                str(out), num_labels=1).to(device)
        log("locked test: scoring once")
        logits = predict(model, locked, cfg, tok, device, textprep)
        probs = probs_from(logits, temperature)
        y = [r["label"] for r in locked]
        report["locked_test"] = report_block(locked, y, probs, t_c, t_r)
        report["baselines_locked_test"] = baselines(locked, y, probs, t_c, t_r)
        # Keyed by split name, because model_c_service/release.py iterates the splits and
        # looks for a matching <split>.jsonl in the dataset to pull each id's text from. A
        # flat list here makes release.py build an empty fixture and stop.
        (out / "test_predictions.json").write_text(json.dumps({
            "test_locked": [
                {"id": r["id"], "threat": r["threat"], "kind": r["kind"],
                 "label": r["label"], "logit": z, "p": p, "decision": d}
                for r, z, p, d in zip(locked, logits, probs, decisions(probs, t_c, t_r))],
        }, indent=1), encoding="utf-8")

        gate = report["locked_test"].get("confirm_precision")
        report["gate_confirm_precision_0_85"] = (
            "not evaluated" if gate is None else "PASS" if gate >= 0.85 else "FAIL")
        log(f"gate (locked-test confirm precision >= 0.85): "
            f"{report['gate_confirm_precision_0_85']} ({gate})")

        # The parity fixture itself is built on the laptop by model_c_service/release.py, which
        # samples test_predictions.json by hash and pulls each id's text out of the dataset.
        # Writing a second fixture here would be a second format to keep in step, so this only
        # records what release.py needs to know about the run that produced the scores.
        (out / "run_env.json").write_text(json.dumps({
            "version": cfg["version"], "temperature": cfg["temperature"],
            "t_c": t_c, "t_r": t_r,
            "transformers": __import__("transformers").__version__,
            "torch": torch.__version__, "device": device,
            "note": ("model_c_service/release.py builds parity/<version>.jsonl from "
                     "test_predictions.json and the dataset, then parity_check.py recomputes "
                     "it on CPU: it fails above 1e-3, and also on a drift inside 1e-3 that "
                     "moves a decision across t_c or t_r."),
        }, indent=1), encoding="utf-8")

    # ---- the ablation the plan asks for: the same thing, told the analyzer's score
    if args.stage in ("all", "ablation"):
        log("ablation: the analyzer score IS in the input")
        missing = sum(1 for f in folds for r in f if r.get("analyzer_score") is None)
        if missing:
            report["ablation"] = {
                "skipped": True,
                "why": (f"{missing} rows have no analyzer_score. The dataset is built from ground "
                        "truth, not from analyzer output, so there is no real score to show the "
                        "model. Run the analyzers over the rows first (plan 3a, 'realistic "
                        "candidates'); inventing a score here would measure leakage from the "
                        "label, not the value of the score."),
            }
            log("ablation skipped: " + report["ablation"]["why"])
        else:
            train = folds[1] + folds[2]
            _m, logits = train_once(train, folds[0], cfg, tok, best[0], best[1], device, textprep,
                                    include_score=True)
            y = [r["label"] for r in folds[0]]
            p = probs_from(logits, 1.0)
            report["ablation"] = {"skipped": False, "fold0": report_block(folds[0], y, p, t_c, t_r)}

    (out / "final_report.json").write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    log(f"wrote {out / 'final_report.json'}")
    files = sorted(p for p in out.iterdir() if p.is_file())
    digest = hashlib.sha256()
    for f in files:
        digest.update(f.name.encode())
        digest.update(f.read_bytes())
    log("artifact sha256 " + digest.hexdigest())
    print(json.dumps({k: report[k] for k in ("chosen", "calibration", "thresholds")
                      if k in report}, indent=1))


if __name__ == "__main__":
    main()
