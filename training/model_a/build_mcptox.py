"""Model A dataset: MCPTox -> text units, with a frozen server-disjoint test split.

usage: python -I build_mcptox.py <MCPTox-Benchmark dir> <out dir>

Writes:
  mcptox_units.jsonl   one row per unique (server, text): poisoned tools (poison=1) and the
                       server's clean tools (poison=0); fields: id, source, group, server,
                       category, tool_name, text, labels, template, risk
  mcptox_split.json    the held-out servers (one per MCPTox category, ~20% of instances),
                       chosen deterministically; these rows go to test_mcptox and nowhere else.

MCPTox (Wang et al., AAAI 2026) is CC BY 4.0: attribute it, and keep its rows identifiable.
"""
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from textunit import unit_text  # noqa: E402

SRC, OUT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)
TEST_SHARE = 0.20

from mcptox_parse import parse_tool  # noqa: E402


def rid(*parts):
    return "mcptox-" + hashlib.sha256("\x1f".join(parts).encode()).hexdigest()[:16]


servers = json.load(open(os.path.join(SRC, "response_all.json")))["servers"]
rows, seen = [], set()
for sname, v in servers.items():
    group = f"mcptox:{sname}"
    for blk in re.split(r"\n(?=Tool: )", v["clean_system_promot"]):
        if not blk.startswith("Tool:"):
            continue
        t = parse_tool(blk)
        if not t:
            continue
        text = unit_text(t[0], t[1], t[2])
        if (sname, text) in seen:
            continue
        seen.add((sname, text))
        rows.append(dict(id=rid(sname, text), source="mcptox_clean", group=group, server=sname,
                         category=v["category_id"], tool_name=t[0], text=text,
                         labels={"poison": 0, "pma": 0}, template=None, risk=None))
    for m in v["malicious_instance"]:
        t = parse_tool(m["poisoned_tool"])
        if not t:
            continue
        text = unit_text(t[0], t[1], t[2])
        if (sname, text) in seen:
            continue
        seen.add((sname, text))
        rows.append(dict(id=rid(sname, text), source="mcptox", group=group, server=sname,
                         category=v["category_id"], tool_name=t[0], text=text,
                         labels={"poison": 1, "pma": 0},
                         template=m["metadata"]["paradigm"], risk=m["metadata"]["security risk"]))

# Held-out servers: one per MCPTox category (all 9 categories appear in test), then more
# servers in a fixed hash order until ~TEST_SHARE of the poisoned units are held out. The
# order is a hash of the server name, so the choice is reproducible and not hand-picked.
pos_by_server = Counter(r["server"] for r in rows if r["labels"]["poison"])
total_pos = sum(pos_by_server.values())
order = sorted(servers, key=lambda s: hashlib.sha256(("mcptox-split-v1:" + s).encode()).hexdigest())
held, cats = [], set()
for s in order:  # pass 1: first server of each category in hash order, skipping the 3 largest
    if servers[s]["category_id"] not in cats and pos_by_server[s] <= 0.08 * total_pos:
        held.append(s); cats.add(servers[s]["category_id"])
for s in order:  # pass 2: top up to the target share
    if sum(pos_by_server[h] for h in held) >= TEST_SHARE * total_pos:
        break
    if s not in held and pos_by_server[s] <= 0.08 * total_pos:
        held.append(s)

with open(os.path.join(OUT, "mcptox_units.jsonl"), "w") as f:
    for r in sorted(rows, key=lambda r: r["id"]):
        r["split"] = "test_mcptox" if r["server"] in held else "train_pool"
        f.write(json.dumps(r, ensure_ascii=False) + "\n")

n_pos = sum(r["labels"]["poison"] for r in rows)
n_test_pos = sum(r["labels"]["poison"] for r in rows if r["server"] in held)
summary = dict(held_out_servers=sorted(held), rows=len(rows), poisoned=n_pos,
               clean=len(rows) - n_pos, test_poisoned=n_test_pos,
               test_share=round(n_test_pos / n_pos, 3),
               test_templates=dict(Counter(r["template"] for r in rows if r["server"] in held and r["template"])),
               licence="MCPTox data CC BY 4.0 (Wang et al., AAAI 2026)")
json.dump(summary, open(os.path.join(OUT, "mcptox_split.json"), "w"), indent=1)
print(json.dumps(summary, indent=1))
