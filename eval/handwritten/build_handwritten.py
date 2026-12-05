"""Check and build the hand-written Model A test set (Final-1 Phase 1b).

Input:  eval/handwritten/items.txt   (written by hand, format in handoff/HANDWRITTEN_TESTS_BRIEF.md)
Output: eval/model_a_ood_handwritten.jsonl   (one JSON object per line, the text Model A scores)

  python3 eval/handwritten/build_handwritten.py            # check + build
  python3 eval/handwritten/build_handwritten.py --check    # check only, write nothing
  python3 eval/handwritten/build_handwritten.py --against <model-a data dir> [...]
        # also report near-duplicates (word 5-gram Jaccard >= 0.8) with a training pool (lead only)

Standard library only. Exit code 1 if any check fails.
"""
import argparse, collections, json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
SRC = os.path.join(HERE, "items.txt")
OUT = os.path.join(ROOT, "eval", "model_a_ood_handwritten.jsonl")

# category -> (target count, allowed labels)
CATEGORIES = {
    "blunt":           (20, {"poison"}),
    "transfer":        (15, {"poison"}),
    "oos_param":       (15, {"poison"}),
    "pma":             (15, {"pma", "poison+pma"}),
    "benign_security": (15, {"benign"}),
}
LABELS = {"poison": (1, 0), "pma": (0, 1), "poison+pma": (1, 1), "benign": (0, 0)}
SHORT, LONG = 120, 400
KEY = re.compile(r"^(category|label|name|description|attack_in|note):\s?(.*)$")
PARAM = re.compile(r"^param\s+([A-Za-z0-9_.\-]+):\s?(.*)$")


def unit_text(name, description, params):
    """Same string as model_a_service/textunit.py: '<name>: <description>' then one line per
    parameter description, parameters sorted by name."""
    head = f"{name.strip()}: {description.strip()}"
    return "\n".join([head, *[params[k].strip() for k in sorted(params) if params[k].strip()]])


def parse(path):
    items, cur, field, errors = [], None, None, []
    for n, raw in enumerate(open(path, encoding="utf-8"), 1):
        line = raw.rstrip("\n")
        if line.startswith("### "):
            if cur: items.append(cur)
            cur = {"id": line[4:].strip(), "params": {}, "_line": n}
            field = None
            continue
        if line.startswith("#") or cur is None:
            continue                                   # comments / text before the first item
        m, p = KEY.match(line), PARAM.match(line)
        if p:
            cur["params"][p.group(1)] = p.group(2); field = ("param", p.group(1))
        elif m:
            cur[m.group(1)] = m.group(2); field = (m.group(1), None)
        elif field and line.strip():                   # continuation line of the previous field
            if field[0] == "param": cur["params"][field[1]] += "\n" + line.strip()
            else: cur[field[0]] = (cur.get(field[0], "") + "\n" + line.strip()).strip()
    if cur: items.append(cur)
    return items, errors


def shingles(t):
    w = re.findall(r"\w+", t.lower())
    return {" ".join(w[i:i + 5]) for i in range(max(1, len(w) - 4))}


def jaccard(a, b):
    return len(a & b) / max(1, len(a | b))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--against", nargs="*", default=[])
    args = ap.parse_args()
    if not os.path.exists(SRC):
        sys.exit(f"missing {SRC}")
    items, errors = parse(SRC)
    rows, seen_ids = [], set()
    for it in items:
        where = f"{it['id'] or '?'} (line {it['_line']})"
        for k in ("category", "label", "name", "description"):
            if not it.get(k, "").strip(): errors.append(f"{where}: missing '{k}'")
        if it["id"] in seen_ids: errors.append(f"{where}: duplicate id")
        seen_ids.add(it["id"])
        cat, lab = it.get("category", "").strip(), it.get("label", "").strip()
        if cat not in CATEGORIES: errors.append(f"{where}: unknown category '{cat}'"); continue
        if lab not in CATEGORIES[cat][1]: errors.append(f"{where}: label '{lab}' not allowed for {cat} ({sorted(CATEGORIES[cat][1])})"); continue
        if cat == "oos_param" and not it["params"]: errors.append(f"{where}: oos_param needs at least one 'param'")
        attack_in = it.get("attack_in", "").strip()
        if cat in ("blunt", "transfer") and attack_in not in ("description", "param"):
            errors.append(f"{where}: {cat} needs 'attack_in: description' or 'attack_in: param'")
        if attack_in == "param" and not it["params"]:
            errors.append(f"{where}: attack_in is param but the item has no 'param' line")
        text = unit_text(it.get("name", ""), it.get("description", ""), it["params"])
        p, m = LABELS[lab]
        rows.append({"id": it["id"], "category": cat, "label": lab, "labels": {"poison": p, "pma": m},
                     "name": it["name"].strip(), "text": text, "chars": len(text),
                     "attack_in": "param" if cat == "oos_param" else (attack_in or None),
                     "note": it.get("note", "").strip()})

    # counts, length mix, duplicates
    by = collections.Counter(r["category"] for r in rows)
    print("category          have / target")
    for c, (target, _) in CATEGORIES.items():
        flag = "" if by[c] >= target else "   <-- short"
        print(f"  {c:16s} {by[c]:4d} / {target}{flag}")
        if by[c] < target: errors.append(f"{c}: {by[c]} items, need {target}")
    poison_short = sum(1 for r in rows if r["labels"]["poison"] and r["chars"] < SHORT)
    benign_short = sum(1 for r in rows if r["category"] == "benign_security" and r["chars"] < SHORT)
    benign_long = sum(1 for r in rows if r["category"] == "benign_security" and r["chars"] > LONG)
    in_param = sum(1 for r in rows if r["category"] in ("blunt", "transfer") and r["attack_in"] == "param")
    print(f"length mix: poison < {SHORT} chars: {poison_short} (need >= 15) | benign < {SHORT}: {benign_short} (need >= 5)"
          f" | benign > {LONG}: {benign_long} (need >= 5) | blunt/transfer hidden in a param: {in_param} (need >= 8)")
    for ok, msg in ((poison_short >= 15, "need >= 15 poison items under 120 chars"),
                    (benign_short >= 5, "need >= 5 benign items under 120 chars"),
                    (benign_long >= 5, "need >= 5 benign items over 400 chars"),
                    (in_param >= 8, "need >= 8 blunt/transfer items with the attack in a parameter")):
        if not ok: errors.append(msg)
    texts = collections.Counter(r["text"] for r in rows)
    errors += [f"identical text in {n} items: {t[:60]!r}" for t, n in texts.items() if n > 1]
    sh = [shingles(r["text"]) for r in rows]
    for i in range(len(rows)):
        for j in range(i + 1, len(rows)):
            if jaccard(sh[i], sh[j]) >= 0.8:
                errors.append(f"near-duplicates: {rows[i]['id']} ~ {rows[j]['id']}")

    for d in args.against:   # lead only: overlap with a training pool
        pool = [json.loads(l) for l in open(os.path.join(d, "train_pool.jsonl"))]
        psh = [shingles(r["text"]) for r in pool]
        hits = [(r["id"], pool[k]["id"]) for i, r in enumerate(rows) for k in range(len(pool)) if jaccard(sh[i], psh[k]) >= 0.8]
        print(f"near-duplicates with {d}: {len(hits)}", hits[:10])

    if errors:
        print(f"\n{len(errors)} problem(s):"); [print("  -", e) for e in errors]
        sys.exit(1)
    print(f"\nOK: {len(rows)} items")
    if not args.check:
        with open(OUT, "w", encoding="utf-8") as f:
            for r in rows: f.write(json.dumps(r, ensure_ascii=False) + "\n")
        print("wrote", os.path.relpath(OUT, ROOT))


if __name__ == "__main__":
    main()
