"""Build the Model B v8.3 dataset from v8.2 (Final-1 Phase 2).

  kaggle datasets download muhammadtalhaqamar/model-b-v8-data -p <V8> --unzip
  kaggle kernels output muhammadtalhaqamar/model-b-v8 -p <V8OUT>        # wild_scores.json, final_report.json
  python3 training/model_b/build_v83.py --v8 <V8> --v8out <V8OUT> --out <OUT>

Run from the repository root. Changes from v8.2 (MID1_REPORT §10, training/AUDIT_A_B.md B4):
  1. drop every row from the 9 repositories that are also in the marketplace evaluation
     (eval/corpus.json, eval/benign.json);
  2. split wild_eval by repository: one half supplies hard negatives, the other half is the only
     wild set v8.3 is evaluated on (v8.2's numbers on that same half are recorded here);
     wild repositories that are also evaluation repositories are excluded from both;
  3. hard negatives = functions from the first half that v8.2 scored at FAIL (calibrated >= 0.75),
     where the taint analyzers find no flow from any parameter to a sink AND the risky call has
     literal-only arguments (api_use risky_literal) or the function takes no parameters.
     A sample goes to a hand check; ids rejected there (--rejected) are left out.
Nothing is generated. Test sets are copied unchanged.
"""
import argparse, ast, collections, hashlib, json, os, random, re, shutil, subprocess, sys, textwrap

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(ROOT, "ast_taint_analyzer", "src"))
from ast_taint.analyzer import analyze_source  # noqa: E402

CLASSES = ["cmdi", "path", "ssrf", "codei", "sqli", "deser"]
FAIL_CAL, REVIEW_CAL = 0.75, 0.40
PER_REPO_CAP = 40          # hard negatives per repository, so one repo can't dominate
SPOTCHECK_N = 50
SEED = 83


def jl(p):
    return [json.loads(l) for l in open(p)] if os.path.exists(p) else []


def wjl(p, rows):
    with open(p, "w") as f:
        for r in rows: f.write(json.dumps(r) + "\n")


def norm_repo(u):
    u = (u or "").lower().strip().rstrip("/")
    u = re.sub(r"\.git$", "", u)
    u = re.sub(r"^https?://(www\.)?github\.com/", "", u)
    return "/".join(u.split("/")[:2])


def eval_repos():
    out = set()
    for name in ("corpus", "benign"):
        d = json.load(open(os.path.join(ROOT, "eval", f"{name}.json")))
        items = next((d[k] for k in ("releases", "items", "cases", "repos", "servers") if k in d), None) or list(d.values())
        out |= {norm_repo(i["repo"]) for i in items}
    return out


def calibrate(raw, fail, review):
    """Same piecewise map as the v8 kernel: raw class score -> marketplace scale."""
    out = {}
    for c in CLASSES:
        x, rv, fl = raw[c], review[c], fail[c]
        if x < rv: v = REVIEW_CAL * x / max(rv, 1e-9)
        elif fl is None: v = REVIEW_CAL + (FAIL_CAL - 0.01 - REVIEW_CAL) * (x - rv) / max(1 - rv, 1e-9)
        elif x < fl: v = REVIEW_CAL + (FAIL_CAL - REVIEW_CAL) * (x - rv) / max(fl - rv, 1e-9)
        else: v = FAIL_CAL + (1 - FAIL_CAL) * (x - fl) / max(1 - fl, 1e-9)
        out[c] = min(1.0, max(0.0, v))
    return out


def h(s):
    return hashlib.sha256(s.encode()).hexdigest()


def py_check(code):
    """(parse_ok, n_params, any_flow) for one Python function (methods arrive indented)."""
    code = textwrap.dedent(code)
    try:
        fa = analyze_source(code, all_functions=True)
    except Exception:
        return False, None, None
    if not fa.parse_ok: return False, None, None
    try:
        fn = next(n for n in ast.walk(ast.parse(code)) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)))
        a = fn.args
        names = [x.arg for x in a.posonlyargs + a.args + a.kwonlyargs] + ([a.vararg.arg] if a.vararg else []) + ([a.kwarg.arg] if a.kwarg else [])
        n_params = len([n for n in names if n not in ("self", "cls")])
    except Exception:
        n_params = None
    return True, n_params, any(t.hits for t in fa.tools)


TS_PARAMS = re.compile(r"^[^{(]*?\(([^)]*)\)", re.S)


def ts_n_params(code):
    m = TS_PARAMS.match(code.strip())
    if not m: return None
    inner = re.sub(r"[{}\[\]]", "", m.group(1)).strip()
    return 0 if not inner else len([p for p in inner.split(",") if p.strip()])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--v8", required=True); ap.add_argument("--v8out", required=True); ap.add_argument("--out", required=True)
    ap.add_argument("--rejected", help="JSON list of hard-negative ids rejected in the hand check")
    ap.add_argument("--work", default=None, help="scratch dir for the TS analyzer run")
    args = ap.parse_args()
    rng = random.Random(SEED)
    os.makedirs(args.out, exist_ok=True)
    work = args.work or args.out
    rep = json.load(open(os.path.join(args.v8out, "final_report.json")))
    fail, review = rep["thresholds_raw"]["fail"], rep["thresholds_raw"]["review"]
    ev = eval_repos()

    # 1. drop the evaluation repositories
    pool = jl(os.path.join(args.v8, "train_pool.jsonl"))
    dropped = collections.Counter(norm_repo(r["repo"]) for r in pool if norm_repo(r["repo"]) in ev)
    pool = [r for r in pool if norm_repo(r["repo"]) not in ev]
    assert not any(norm_repo(r["repo"]) in ev for r in pool)
    pool_repo_fold = {norm_repo(r["repo"]): r["fold"] for r in pool}

    # 2. split wild by repository
    wild = jl(os.path.join(args.v8, "wild_eval.jsonl"))
    wscore = {r["id"]: r["scores"] for r in json.load(open(os.path.join(args.v8out, "wild_scores.json")))}
    repos = sorted({norm_repo(r["repo"]) for r in wild} - ev, key=h)
    neg_repos, held_repos = set(repos[: len(repos) // 2]), set(repos[len(repos) // 2:])
    held = [r for r in wild if norm_repo(r["repo"]) in held_repos]
    neg_src = [r for r in wild if norm_repo(r["repo"]) in neg_repos]

    def flag_rates(rows):
        a = [max(calibrate(wscore[r["id"]], fail, review).values()) for r in rows]
        best = collections.defaultdict(float)
        for r, x in zip(rows, a): best[norm_repo(r["repo"])] = max(best[norm_repo(r["repo"])], x)
        return {"n": len(rows), "fail": round(sum(x >= FAIL_CAL for x in a) / len(a), 4),
                "review": round(sum(x >= REVIEW_CAL for x in a) / len(a), 4),
                "repos": len(best), "repo_fail": round(sum(v >= FAIL_CAL for v in best.values()) / len(best), 4)}

    # 3. hard-negative candidates
    cand = []
    for r in neg_src:
        cal = calibrate(wscore[r["id"]], fail, review)
        top = max(cal, key=cal.get)
        if cal[top] >= FAIL_CAL:
            cand.append((r, top, cal[top]))
    py = [(r, c, s) for r, c, s in cand if r["language"] == "python"]
    tsj = [(r, c, s) for r, c, s in cand if r["language"] in ("typescript", "javascript")]
    checked, reasons = [], collections.Counter()
    for r, c, s in py:
        ok, n_params, flow = py_check(r["code"])
        if not ok: reasons["py_parse_failed"] += 1; continue
        if flow: reasons["taint_flow_found"] += 1; continue
        if not (r.get("api_use") == "risky_literal" or n_params == 0): reasons["params_not_literal"] += 1; continue
        checked.append((r, c, s))
    tin, tout = os.path.join(work, "v83_ts_in.jsonl"), os.path.join(work, "v83_ts_out.jsonl")
    wjl(tin, [{"id": r["id"], "language": r["language"], "code": r["code"]} for r, _, _ in tsj])
    subprocess.run(["node", os.path.join(ROOT, "training", "model_b", "ts_taint_functions.js"), tin, tout], check=True)
    tres = {x["id"]: x for x in jl(tout)}
    for r, c, s in tsj:
        t = tres.get(r["id"])
        if not t or not t["ok"]: reasons["ts_analyzer_failed"] += 1; continue
        if t["findings"]: reasons["taint_flow_found"] += 1; continue
        if not (r.get("api_use") == "risky_literal" or ts_n_params(r["code"]) == 0): reasons["params_not_literal"] += 1; continue
        checked.append((r, c, s))

    rejected = set(json.load(open(args.rejected))) if args.rejected else set()
    by_repo = collections.defaultdict(list)
    for x in checked:
        if x[0]["id"] not in rejected: by_repo[norm_repo(x[0]["repo"])].append(x)
    hard = []
    for repo, xs in sorted(by_repo.items()):
        xs.sort(key=lambda x: x[0]["id"])
        rng.shuffle(xs)
        for r, c, s in xs[:PER_REPO_CAP]:
            fold = pool_repo_fold.get(repo, int(h(repo), 16) % 3)
            hard.append({**{k: r[k] for k in ("id", "language", "repo", "code", "code_sha256", "normalized_code", "model_code",
                                              "parses_standalone", "provenance_url", "func_name", "api_use") if k in r},
                         "source": "mcp_hardneg", "tier": "silver", "label": 0, "labels": {c2: 0 for c2 in CLASSES},
                         "fold": fold, "focus_spans": None, "review_verdict": "taint_confirmed",
                         "review_why": f"v8.2 false alarm on real MCP code ({c} {s:.2f}); no parameter reaches a sink"})
    pool_hashes = {r["code_sha256"] for r in pool}
    hard = [r for r in hard if r["code_sha256"] not in pool_hashes]
    pool += hard

    # pairs for the pairwise loss: vulnerable/fixed twins that both survived the repo drop
    ids = {r["id"] for r in pool}
    pairs = sorted({i[: -len("-vuln")] for i in ids if i.endswith("-vuln") and i[: -len("-vuln")] + "-fixed" in ids})

    # write
    wjl(os.path.join(args.out, "train_pool.jsonl"), pool)
    wjl(os.path.join(args.out, "wild_eval.jsonl"), held)
    for n in ("synthetic_train", "test_fresh_cmdi", "test_v6", "test_mcp_new"):
        shutil.copy(os.path.join(args.v8, f"{n}.jsonl"), os.path.join(args.out, f"{n}.jsonl"))
    rng2 = random.Random(SEED + 1)
    spot = rng2.sample(hard, min(SPOTCHECK_N, len(hard)))
    wjl(os.path.join(work, "v83_spotcheck.jsonl"), spot)
    kinds = collections.Counter("vuln" if r["label"] == 1 else ("literal" if r["source"] == "corpus_literal" else
                                ("ordinary" if r["source"] == "corpus" else ("mcp_hardneg" if r["source"] == "mcp_hardneg" else "hard"))) for r in pool)
    stats = {
        "version": "v8.3",
        "dropped_eval_repos": dict(dropped), "dropped_rows": sum(dropped.values()),
        "pool_rows": len(pool), "kinds": dict(kinds),
        "positives_per_class": dict(collections.Counter(c for r in pool if r["label"] == 1 for c, v in r["labels"].items() if v)),
        "per_fold": {f: dict(collections.Counter(("vuln" if r["label"] == 1 else "neg") for r in pool if r["fold"] == f)) for f in (0, 1, 2)},
        "pairs": len(pairs),
        "wild_split": {"neg_source_repos": len(neg_repos), "heldout_repos": len(held_repos),
                       "excluded_eval_repos": sorted({norm_repo(r["repo"]) for r in wild} & ev)},
        "v82_on_heldout_wild": flag_rates(held),
        "hard_negatives": {"candidates_at_fail": len(cand), "python": len(py), "ts_js": len(tsj), "passed_checks": len(checked),
                           "rejected_by_hand": len(rejected), "kept_after_cap": len(hard), "per_class": dict(collections.Counter(
                               x[1] for x in checked)), "excluded": dict(reasons)},
        "spotcheck_n": len(spot),
    }
    json.dump(stats, open(os.path.join(args.out, "stats_v83.json"), "w"), indent=1)
    json.dump(pairs, open(os.path.join(args.out, "pairs.json"), "w"))
    print(json.dumps(stats, indent=1))


if __name__ == "__main__":
    main()
