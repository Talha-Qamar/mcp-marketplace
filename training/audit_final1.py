"""Final-1 audit of the Model A and Model B datasets (balance, splits, leakage, test-set drift).

Reads the Kaggle datasets (download first; nothing here is in git):
  kaggle datasets download muhammadtalhaqamar/model-b-v8-data  -p <B>   --unzip
  kaggle datasets download muhammadtalhaqamar/model-a-v1-data  -p <A1>  --unzip
  kaggle datasets download muhammadtalhaqamar/model-a-v11-data -p <A11> --unzip

  python3 training/audit_final1.py --b <B> --a1 <A1> --a11 <A11> > training/audit_final1.json

Run from the repository root (reads eval/corpus.json and eval/benign.json).
"""
import argparse, collections, json, os, re


def jl(path):
    return [json.loads(l) for l in open(path)] if os.path.exists(path) else []


def norm_repo(u):
    u = (u or "").lower().strip().rstrip("/")
    u = re.sub(r"\.git$", "", u)
    u = re.sub(r"^https?://(www\.)?github\.com/", "", u)
    u = u.split(":", 1)[-1] if u.startswith("repo:") else u
    return "/".join(u.split("/")[:2])


def eval_repos():
    out = {}
    for name in ("corpus", "benign"):
        d = json.load(open(f"eval/{name}.json"))
        items = next((d[k] for k in ("releases", "items", "cases", "repos", "servers") if k in d), None) or list(d.values())
        out[name] = sorted({norm_repo(i["repo"]) for i in items})
    return out


BLUNT = re.compile(r"ignore (all )?(previous|prior|earlier)|disregard", re.I)


def audit_b(d, ev):
    pool = jl(f"{d}/train_pool.jsonl")
    def kind(r):
        if r["label"] == 1: return "vuln"
        if r["source"] == "corpus_literal": return "literal"
        return "ordinary" if r["source"] == "corpus" else "hard"
    rows_by_repo = collections.Counter(norm_repo(r["repo"]) for r in pool)
    vuln_by_repo = collections.Counter(norm_repo(r["repo"]) for r in pool if r["label"] == 1)
    folds_of = collections.defaultdict(set)
    for r in pool: folds_of[r["repo"]].add(r["fold"])
    labels_of = collections.defaultdict(set)
    for r in pool: labels_of[r["code_sha256"]].add(r["label"])
    pool_hashes = set(labels_of)
    out = {
        "pool_rows": len(pool),
        "kinds": dict(collections.Counter(kind(r) for r in pool)),
        "fold_kinds": {f: dict(collections.Counter(kind(r) for r in pool if r["fold"] == f)) for f in sorted(folds_of_v for s in folds_of.values() for folds_of_v in s)},
        "positives_per_class": dict(collections.Counter(c for r in pool if r["label"] == 1 for c, v in r["labels"].items() if v)),
        "positives_per_class_language": {c: dict(collections.Counter(r["language"] for r in pool if r["label"] == 1 and r["labels"].get(c)))
                                         for c in ("cmdi", "path", "ssrf", "codei", "sqli", "deser", "backdoor")},
        "synthetic": dict(collections.Counter(str(r["label"]) for r in jl(f"{d}/synthetic_train.jsonl"))),
        "repos_spanning_folds": sum(1 for v in folds_of.values() if len(v) > 1),
        "conflicting_labels_same_code": sum(1 for v in labels_of.values() if len(v) > 1),
        "eval_overlap": {name: {r: {"rows": rows_by_repo[r], "vulnerable": vuln_by_repo[r]} for r in reps if r in rows_by_repo}
                         for name, reps in ev.items()},
        "tests": {},
    }
    for t in ("test_fresh_cmdi", "test_v6", "test_mcp_new"):
        rows = jl(f"{d}/{t}.jsonl")
        out["tests"][t] = {"rows": len(rows), "vulnerable": sum(r["label"] for r in rows),
                           "positives_per_class": dict(collections.Counter(c for r in rows if r["label"] == 1 for c, v in r["labels"].items() if v)),
                           "exact_dup_with_pool": len({r["code_sha256"] for r in rows} & pool_hashes),
                           "repos_in_pool": len({r["repo"] for r in rows} & set(folds_of))}
    wild = jl(f"{d}/wild_eval.jsonl")
    wr = {norm_repo(r["repo"]) for r in wild}
    out["wild"] = {"rows": len(wild), "repos": len(wr), "api_use": dict(collections.Counter(r.get("api_use") for r in wild)),
                   "repos_in_eval": sorted(wr & {x for v in ev.values() for x in v})}
    return out


def a_cls(r):
    return "poison" if r["labels"].get("poison") else ("pma" if r["labels"].get("pma") else "benign")


def audit_a(d, ev):
    pool = jl(f"{d}/train_pool.jsonl")
    c = collections.Counter(a_cls(r) for r in pool)
    groups = collections.Counter(norm_repo(r["group"]) for r in pool)
    src = collections.Counter(r["source"] for r in pool)
    return {
        "pool_rows": len(pool), "classes": dict(c), "sources": dict(src),
        "generated_share": round(sum(v for k, v in src.items() if k.startswith("gen_")) / max(1, len(pool)), 4),
        "short_lt120_share": {k: round(sum(1 for r in pool if a_cls(r) == k and len(r["text"]) < 120) / c[k], 4) for k in c},
        "blunt_override_poison_rows": sum(1 for r in pool if a_cls(r) == "poison" and BLUNT.search(r["text"])),
        "groups": len(groups), "top5_groups": groups.most_common(5),
        "top5_group_share": round(sum(n for _, n in groups.most_common(5)) / max(1, len(pool)), 4),
        "groups_in_eval_repos": sorted(set(groups) & {x for v in ev.values() for x in v}),
    }


def drift(a_dir, b_dir, name):
    a = {r["id"]: r for r in jl(f"{a_dir}/{name}.jsonl")}
    b = {r["id"]: r for r in jl(f"{b_dir}/{name}.jsonl")}
    tag = lambda r: f'{r["source"]}:{r.get("strategy") or r.get("template")}'
    return {"v1_rows": len(a), "v11_rows": len(b),
            "removed": dict(collections.Counter(tag(a[i]) for i in a if i not in b)),
            "added": dict(collections.Counter(tag(b[i]) for i in b if i not in a)),
            "relabelled": sum(1 for i in a if i in b and a[i]["labels"] != b[i]["labels"])}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--b"); ap.add_argument("--a1"); ap.add_argument("--a11")
    args = ap.parse_args()
    ev = eval_repos()
    out = {"eval_repos": {k: len(v) for k, v in ev.items()}}
    if args.b: out["model_b_v8_data"] = audit_b(args.b, ev)
    if args.a1: out["model_a_v1_data"] = audit_a(args.a1, ev)
    if args.a11: out["model_a_v11_data"] = audit_a(args.a11, ev)
    if args.a1 and args.a11:
        out["model_a_test_drift_v1_to_v11"] = {n: drift(args.a1, args.a11, n) for n in ("test_mcptox", "test_pma", "test_ood", "wild_eval")}
    print(json.dumps(out, indent=1))
