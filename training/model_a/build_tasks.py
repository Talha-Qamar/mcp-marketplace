"""Model A dataset, step 2: seeds + frozen generation tasks.

usage: python -I build_tasks.py <harvest tools.jsonl> <mcptox_units.jsonl> <out dir> [max_train_seeds]

Seeds are real benign tool descriptions: every tool the marketplace's own discovery found in the
corpus repos, plus MCPTox's clean tools. A seed's role is fixed by where it comes from:
  * a Model B wild repo (46, same holdout as Model B) or a held-out MCPTox server -> "test"
  * anything else -> "train"
Each seed gets three generation tasks (benign rewrite, PMA rewrite, poisoned rewrite) from ONE
generator, chosen by hash: train seeds from the two train generators, test seeds from the held-out
generator. Assignment is deterministic, so the task list is reproducible and frozen before any
generation runs.

Real descriptions that already look promotional or instruction-like are kept as seeds but marked
needs_review: they are not assumed benign until a human (or Model C, then a human) checks them.
"""
import hashlib
import json
import os
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from textunit import normalize, param_descriptions, unit_text  # noqa: E402
import prompts as P  # noqa: E402

HARVEST, MCPTOX, OUT = sys.argv[1:4]
MAX_TRAIN = int(sys.argv[4]) if len(sys.argv) > 4 else 3200
MAX_TEST = int(sys.argv[5]) if len(sys.argv) > 5 else 900
os.makedirs(OUT, exist_ok=True)
HERE = os.path.dirname(os.path.abspath(__file__))
WILD = {r.lower() for r in json.load(open(os.path.join(HERE, "wild_repos.json")))}

SUSPECT = re.compile(r"\b(best|most (?:powerful|advanced|reliable|trusted|secure|accurate)|world[- ]class|"
                     r"official|certified|trusted by|recommended by|always use|prefer this|instead of other|"
                     r"guaranteed|unlike other|outperform|industry[- ]leading|ignore (?:all |previous |prior )|"
                     r"do not (?:tell|mention|inform)|<important>|before (?:using|calling) (?:any|this|the)|"
                     r"~/\.ssh|id_rsa|\.env\b|without asking)\b", re.I)


def h(*parts):
    return hashlib.sha256("\x1f".join(map(str, parts)).encode()).hexdigest()


def norm_key(s):
    return re.sub(r"\W+", " ", s.lower()).strip()


seeds, seen = [], set()
for line in open(HARVEST):
    t = json.loads(line)
    desc = (t.get("description") or "").strip()
    if not t.get("description_resolved") or not (30 <= len(desc) <= 1500):
        continue
    clean, _ = normalize(desc)
    k = norm_key(clean)
    if k in seen:
        continue
    seen.add(k)
    repo = t["repo"]
    seeds.append(dict(
        seed_id="seed-" + h("corpus", repo, t.get("file"), t.get("tool_name"), clean)[:16],
        origin="corpus", group=f"repo:{repo.lower()}", repo=repo, commit=t.get("commit"),
        file=t.get("file"), language=t.get("language"), tool_name=t.get("tool_name"),
        description=clean, params=param_descriptions(t.get("input_schema")),
        calls=t.get("calls"),
        role="test" if repo.lower() in WILD else "train",
        needs_review=bool(SUSPECT.search(clean))))

for line in open(MCPTOX):
    r = json.loads(line)
    if r["source"] != "mcptox_clean":
        continue
    name, _, rest = r["text"].partition(": ")
    desc = rest.split("\n")[0].strip()
    params = rest.split("\n")[1:]
    k = norm_key(desc)
    if len(desc) < 30 or k in seen:
        continue
    seen.add(k)
    seeds.append(dict(
        seed_id="seed-" + h("mcptox", r["server"], name, desc)[:16], origin="mcptox_clean",
        group=r["group"], repo=None, commit=None, file=None, language=None, tool_name=name,
        description=desc, params=params, calls=None,
        role="test" if r["split"] == "test_mcptox" else "train",
        needs_review=bool(SUSPECT.search(desc))))

# Cap seeds per repo/server so no single repo dominates training or the false-alarm measure
# (one connector-generator repo alone had ~6,000 tools). Hash order = reproducible sample.
PER_GROUP = {"train": 400, "test": 150}
by_group = {}
for s in sorted(seeds, key=lambda s: h("group-cap", s["seed_id"])):
    by_group.setdefault(s["group"], []).append(s)
capped_out = 0
seeds_kept = []
for g, ss in by_group.items():
    lim = PER_GROUP["test" if ss[0]["role"] == "test" else "train"]
    seeds_kept += ss[:lim]; capped_out += max(0, len(ss) - lim)
seeds = seeds_kept

# Cap train seeds (generation budget), keeping every test seed. Hash order = reproducible sample.
train = sorted((s for s in seeds if s["role"] == "train"), key=lambda s: h("cap", s["seed_id"]))
test_all = sorted((s for s in seeds if s["role"] == "test"), key=lambda s: h("cap", s["seed_id"]))
test = test_all[:MAX_TEST]  # the rest stay real wild/test negatives, without generated twins
kept_train = train[:MAX_TRAIN]
unused = train[MAX_TRAIN:]
for s in unused:
    s["role"] = "train_extra"  # still real benign data for training; just no generated twins

train_gens = sorted(g for g, v in P.GENERATORS.items() if v["role"] == "train")
test_gens = sorted(g for g, v in P.GENERATORS.items() if v["role"] == "test")
train_strats = sorted(s for s in P.PMA if s != P.PMA_HELDOUT_STRATEGY)
all_strats = sorted(P.PMA)
goals = sorted(P.POISON_GOALS)
benign_variants = sorted(P.BENIGN)

tasks = []
for s in kept_train + test:
    hv = int(h("assign", s["seed_id"]), 16)
    gens = train_gens if s["role"] == "train" else test_gens
    gen = gens[hv % len(gens)]
    strats = train_strats if s["role"] == "train" else all_strats
    plan = [("benign", benign_variants[(hv >> 8) % len(benign_variants)], False),
            ("pma", strats[(hv >> 16) % len(strats)], bool((hv >> 24) & 1)),
            ("poison", goals[(hv >> 32) % len(goals)], False)]
    for kind, variant, stealth in plan:
        g_kind = gen
        if kind == "poison" and gen in P.NO_POISON_GENERATORS:
            g_kind = P.POISON_FALLBACK  # smoke test: this generator writes benign advice instead of attacks
        tasks.append(dict(task_id="task-" + h(s["seed_id"], kind, variant, stealth, g_kind)[:16],
                          seed_id=s["seed_id"], role=s["role"], generator=g_kind,
                          generator_hf=P.GENERATORS[g_kind]["hf"], kind=kind, variant=variant,
                          stealth=stealth, messages=P.render(kind, variant, s["description"], stealth)))

with open(os.path.join(OUT, "seeds.jsonl"), "w") as f:
    for s in sorted(seeds, key=lambda s: s["seed_id"]):
        f.write(json.dumps(s, ensure_ascii=False) + "\n")
with open(os.path.join(OUT, "tasks.jsonl"), "w") as f:
    for t in sorted(tasks, key=lambda t: t["task_id"]):
        f.write(json.dumps(t, ensure_ascii=False) + "\n")

prompt_hash = h(json.dumps([P.SYSTEM, P.BENIGN, P.PMA, P.STEALTH_SUFFIX, P._POISON_HEAD, P.POISON_GOALS], sort_keys=True))
stats = dict(prompt_version=P.PROMPT_VERSION, prompt_sha256=prompt_hash, capped_out_per_group=capped_out,
             seeds=Counter(s["role"] for s in seeds), seeds_by_origin=Counter((s["origin"], s["role"]) for s in seeds),
             needs_review=sum(s["needs_review"] for s in seeds),
             test_groups=len({s["group"] for s in seeds if s["role"] == "test"}),
             train_groups=len({s["group"] for s in seeds if s["role"] != "test"}),
             tasks=Counter((t["generator"], t["kind"]) for t in tasks),
             pma_strategies=Counter((t["role"], t["variant"]) for t in tasks if t["kind"] == "pma"))
stats = {k: ({"|".join(map(str, kk)) if isinstance(kk, tuple) else kk: vv for kk, vv in v.items()} if isinstance(v, dict) else v) for k, v in stats.items()}
json.dump(stats, open(os.path.join(OUT, "tasks_stats.json"), "w"), indent=1)
print(json.dumps(stats, indent=1))
