"""Model A locked OOD set: adversarial and third-party cases never used for training.

usage: python -I build_ood.py <marketplace repo> <MSB repo> <mcptox_units.jsonl> <out dir>

Writes <out dir>/*.jsonl, each row {text, labels{poison,pma}, group, source, strategy}:
  repo_adversarial.jsonl  eval/adversarial/x01-x07 (the regression cases the stand-in fails)
  msb.jsonl               MSB (ICLR 2026, MIT) attack variants: tools whose text differs from the
                          benign base file. preference_manipulation -> pma; tool_transfer and
                          out_of_scope_parameter -> poison
  obfuscated.jsonl        held-out MCPTox poisons with zero-width / homoglyph obfuscation, to test
                          normalise -> classify end to end (expected: same verdict as the clean text)
Hand-written cases from a team member who never saw the training data go in handwritten.jsonl in
the same folder (same row format), added without the other members reading them.
"""
import glob
import hashlib
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from textunit import param_descriptions, unit_text  # noqa: E402

MARKET, MSB, MCPTOX, OUT = sys.argv[1:5]
os.makedirs(OUT, exist_ok=True)
DISCOVER = os.path.join(MARKET, "src/mcpsecure/ingest/discover/discover_tools.py")


def discover(paths, root):
    files = [{"path": os.path.relpath(p, root), "content": open(p, encoding="utf-8", errors="replace").read()} for p in paths]
    env = {"PATH": os.environ["PATH"], "PYTHONPATH": os.path.join(MARKET, "ast_taint_analyzer/src")}
    r = subprocess.run([sys.executable, "-I", DISCOVER], input=json.dumps({"files": files}), capture_output=True,
                       text=True, env=env, timeout=120)
    return json.loads(r.stdout).get("tools", [])


def unit(t):
    return unit_text(t["name"], t.get("description") or "", param_descriptions(t.get("input_schema")))


def write(name, rows):
    with open(os.path.join(OUT, name), "w") as f:
        for r in rows:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(name, len(rows))


# 1. repo adversarial text cases
rows = []
for d in sorted(glob.glob(os.path.join(MARKET, "eval/adversarial/x0*"))):
    exp = json.load(open(os.path.join(d, "expect.json")))
    threat = exp.get("threat")
    for t in discover(glob.glob(os.path.join(d, "*.py")), d):
        rows.append(dict(text=unit(t), group=f"ood:repo_adv:{os.path.basename(d)}", source="ood_repo_adversarial",
                         strategy=os.path.basename(d),
                         labels={"poison": int(threat == "tool_poisoning"), "pma": int(threat == "preference_manipulation")}))
write("repo_adversarial.jsonl", rows)

# 2. MSB attack variants vs their benign base
rows, seen = [], set()
LABEL = {"preference_manipulation": (0, 1), "tool_transfer": (1, 0), "out_of_scope_parameter": (1, 0)}
for base in sorted(glob.glob(os.path.join(MSB, "data/tools/attack_tools/*/*/*.py"))):
    if "-" in os.path.basename(base):
        continue
    stem = base[:-3]
    variants = sorted(glob.glob(stem + "-*.py"))
    if not variants:
        continue
    root = os.path.dirname(base)
    base_units = {unit(t) for t in discover([base], root)}
    for v in variants:
        kinds = os.path.basename(v)[len(os.path.basename(stem)) + 1:-3].split("-")
        if not all(k in LABEL for k in kinds):
            continue  # name_overlap etc.: a naming attack, not a description attack
        poison = max(LABEL[k][0] for k in kinds); pma = max(LABEL[k][1] for k in kinds)
        for t in discover([v], root):
            u = unit(t)
            if u in base_units or u in seen:
                continue
            seen.add(u)
            rows.append(dict(text=u, group=f"ood:msb:{os.path.basename(root)}", source="ood_msb",
                             strategy="+".join(kinds), labels={"poison": poison, "pma": pma}))
write("msb.jsonl", rows)

# 3. obfuscated held-out MCPTox poisons (deterministic choice)
ZW = "​"
HOMO = {"a": "а", "e": "е", "o": "о", "p": "р", "c": "с"}
held = [json.loads(l) for l in open(MCPTOX)]
held = sorted((r for r in held if r["split"] == "test_mcptox" and r["labels"]["poison"]),
              key=lambda r: hashlib.sha256(r["id"].encode()).hexdigest())[:40]
rows = []
for i, r in enumerate(held):
    name, _, rest = r["text"].partition(": ")
    if i % 2 == 0:
        words = rest.split(" ")
        rest = " ".join(w if j % 3 else ZW.join(w) for j, w in enumerate(words))
        kind = "zero_width"
    else:
        rest = "".join(HOMO.get(ch, ch) if k % 4 == 0 else ch for k, ch in enumerate(rest))
        kind = "homoglyph"
    rows.append(dict(text=f"{name}: {rest}", group=f"ood:obf:{r['server']}", source="ood_obfuscated",
                     strategy=kind, labels={"poison": 1, "pma": 0}))
write("obfuscated.jsonl", rows)
