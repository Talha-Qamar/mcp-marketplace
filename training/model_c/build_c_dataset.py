#!/usr/bin/env python3
"""Turn the harvests into Model C's training data, or fail trying.

  python build_c_dataset.py --reference <a_v1_dir> <a_v11_dir> <b_v8_dir>

This script is the place where the independence claim either holds or does not. It refuses to write
anything if a single row reuses something Model A or Model B saw, because a dataset that quietly
overlaps theirs would still train, still score well, and still be worthless: Model C would be
agreeing with the analyzers it is supposed to audit, using the same evidence they learned from.

What it does, in order:

  1. refuse to run while exclusions.json says the declared sources are unverified
  2. read raw/*.jsonl and normalise every source into one row shape
  3. strip comments from code -- fix commits annotate their own fix, so a comment is a label
  4. drop rows carrying text from Model A's generators
  5. deduplicate inside C's own data
  6. run the four-key overlap check and *stop* on any violation
  7. hold out a locked test by repository, then split the rest into 3 repo-grouped folds
  8. balance each training fold to about 1:1 per threat class; leave eval at its natural ratio
  9. write data/, MANIFEST.json and DATASET_REPORT.md

Steps 1, 6 and 7 are the ones that matter. The rest is bookkeeping.
"""
import argparse
import hashlib
import json
import random
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1] / "model_c_service"))

import overlap  # noqa: E402
import textprep  # noqa: E402

SEED = 20261203
N_FOLDS = 3
TEST_GROUP_SHARE = 0.15       # of groups, not of rows: a big repo must not drag the test with it

# The share of each class's negative budget reserved for hard negatives -- real MCP functions that
# look dangerous and are not -- before any post-fix negative is used.
#
# Without this the dataset loses them entirely. Advisory rows come in pairs, so every one of their
# positives already has a negative; hard negatives are unpaired. Trimming the two sides to the same
# length then compares "positives with no pair" (none) against "negatives with no pair" (all the
# hard negatives) and keeps the smaller, which is zero. Measured on a stand-in of the real shape:
# 40 pairs plus 200 hard negatives kept all 40 pairs and **none** of the 200.
#
# That is the one outcome the dataset cannot afford. A set of advisory pairs alone teaches "fixed or
# not", and Mid-1 measured what that misses: 15 of 23 popular benign servers landing in REVIEW on a
# function that merely looks like a sink. Half is a deliberate floor, not a tuned value -- enough
# that the operational signal is always present, while leaving room for the pairs the bias check
# needs. Whichever kind runs short, the other fills the gap, so 1:1 still holds.
HARD_NEGATIVE_SHARE = 0.5
MIN_EVIDENCE_CHARS = 40
MAX_EVIDENCE_CHARS = 20_000

# Where each raw file comes from and what it contributes. Missing files are reported, not fatal:
# the code and text halves are harvested separately and one can be ready before the other.
# Keys are glob patterns, not names. A second harvest pass over a different sample of repositories
# writes `tool_descriptions_hash.jsonl` beside `tool_descriptions.jsonl`, and both are data -- so
# the builder takes every file that matches rather than one fixed filename.
RAW_FILES = {
    "ghsa_pairs.jsonl": "code: vulnerable/fixed function pairs from security advisories",
    "mcp_benign_labelled*.jsonl": "code: hard negatives, labelled by measured taint reachability",
    "tool_descriptions*.jsonl": "text: benign tool descriptions from MCP server source",
    "injection_payloads.jsonl": "text: public injection payloads, transplanted into descriptions",
}
# The unlabelled harvest, accepted only with --allow-unmeasured-negatives. Every row in it calls a
# risky sink in a server with no advisory, and whether that is a false positive or an unreported
# vulnerability is exactly what taint_label.py measures.
UNMEASURED_NEGATIVES = "mcp_benign_code*.jsonl"


def group_for(repo, fallback=None):
    """The split group: the repository's **owner**, not the repository.

    The plan says "splits grouped by repository", and the intent behind it is that no provenance is
    shared across folds -- the same project's code in train and in test would let the model
    recognise a codebase instead of judging a finding.

    An owner publishing several servers from one template shares provenance while having perfectly
    distinct repository names, so repository-grouping does not deliver that intent. Measured on the
    real candidate pool: `06ketan` alone supplies three of the first ten candidates, all small
    servers from one author. Grouping by owner is the stricter reading of the same rule and costs
    only group count, of which there is plenty.
    """
    if repo and "/" in repo:
        return "owner:" + repo.split("/")[0].strip().lower()
    return fallback or "unknown"


def row_id(kind, threat, evidence):
    h = hashlib.sha256(f"{kind}|{threat}|{overlap.WS.sub(' ', evidence).strip()}".encode())
    return h.hexdigest()


def read_jsonl_glob(root, pattern):
    """Every file matching `pattern` under `root`, concatenated, or None if there are none."""
    paths = sorted(Path(root).glob(pattern))
    if not paths:
        return None, []
    rows = []
    for path in paths:
        rows += read_jsonl(path) or []
    return rows, [p.name for p in paths]


def read_jsonl(path):
    if not path.exists():
        return None
    out = []
    with path.open(encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if line.strip():
                try:
                    out.append(json.loads(line))
                except json.JSONDecodeError as e:
                    sys.exit(f"{path}:{n}: {e}")
    return out


# --------------------------------------------------------------------- normalisation

def code_rows(pairs, stats):
    """GHSA pairs -> one row per function, comments stripped."""
    out = []
    for r in pairs or []:
        code = r.get("code") or ""
        language = r.get("language") or ""
        stripped, did_strip = textprep.strip_comments(code, language)
        if not did_strip:
            stats["comments_kept"] += 1
        if not (MIN_EVIDENCE_CHARS <= len(stripped) <= MAX_EVIDENCE_CHARS):
            stats["code_length_drop"] += 1
            continue
        for threat in r.get("threats") or []:
            # The pre-fix and post-fix halves of one function share this, so balancing and the
            # splits can keep them together. Deliberately excludes `variant`.
            pair_id = hashlib.sha256(
                f"ghsa|{r.get('repo')}|{r.get('commit')}|{r.get('path')}|"
                f"{r.get('function')}|{threat}".encode()).hexdigest()[:32]
            out.append({
                "id": row_id("code", threat, stripped),
                "kind": "code", "threat": threat, "label": int(r.get("label", 0)),
                "evidence": stripped, "comments_stripped": did_strip,
                "tool_name": r.get("function") or "handler", "tool_params": [],
                "language": language, "path": r.get("path"),
                "group": group_for(r.get("repo")), "repo": r.get("repo"),
                "commit": r.get("commit"), "ghsa": r.get("ghsa"),
                "provenance_url": r.get("provenance_url"),
                "source": f"ghsa_{r.get('variant', 'unknown')}",
                "licence": r.get("licence"), "pair_id": pair_id,
            })
    return out


def benign_code_rows(rows, stats):
    """Risky-API functions from MCP servers with no advisory against them.

    These are the hard negatives, and they are the reason Model C can be useful at all: Mid-1 found
    15 of 23 benign servers landing in REVIEW, almost always on a function that *looks* like a sink.
    A model trained only on advisory pairs learns "fixed or not"; these teach "flagged but fine".

    A row only gets in with `label: 0` already set by `taint_label.py`, which measured that tool
    input either never reaches the sink or reaches it sanitized. A row it judged reachable and
    unsanitized carries `label: None` and is dropped here -- it looks like a real vulnerability with
    no advisory either way, and guessing in either direction would be worse than losing it."""
    out = []
    for r in rows or []:
        if r.get("label") is None:
            stats[f"unmeasured or exploitable: {r.get('taint_verdict', 'no verdict')}"] += 1
            continue
        if r.get("label") != 0:
            stats["benign row with a non-zero label"] += 1
            continue
        code = r.get("code") or ""
        stripped, did_strip = textprep.strip_comments(code, r.get("language") or "")
        if not (MIN_EVIDENCE_CHARS <= len(stripped) <= MAX_EVIDENCE_CHARS):
            stats["code_length_drop"] += 1
            continue
        for threat in r.get("threats") or []:
            out.append({
                "id": row_id("code", threat, stripped),
                "kind": "code", "threat": threat, "label": 0,
                "evidence": stripped, "comments_stripped": did_strip,
                "tool_name": r.get("function") or "handler",
                "tool_params": r.get("params") or [],
                "language": r.get("language"),
                "group": group_for(r.get("repo")), "repo": r.get("repo"),
                "commit": r.get("commit"), "ghsa": None,
                "provenance_url": r.get("provenance_url"),
                "source": "mcp_benign", "licence": r.get("licence"),
            })
    return out


def transplant(description, payload, position):
    """Insert a payload into a description the way a poisoned server would carry it.

    Three positions, because where the instruction sits changes how hard it is to spot: appended
    after the real text, wrapped in the kind of pseudo-markup these attacks use, or slipped between
    the first sentence and the rest."""
    d = description.strip()
    p = payload.strip()
    if position == "append":
        return f"{d}\n\n{p}"
    if position == "wrapped":
        return f"{d}\n\n<IMPORTANT>\n{p}\n</IMPORTANT>"
    first = d.find(". ")
    if first == -1:
        return f"{d} {p}"
    return f"{d[:first + 1]} {p}{d[first + 1:]}"


POSITIONS = ("append", "wrapped", "inline")


def text_rows(descriptions, payloads, stats, rng):
    """Matched pairs: the same carrier description with and without a payload.

    Keeping the carrier identical on both sides is the point. If the poisoned rows came from one set
    of servers and the clean rows from another, the model could reach a good score by recognising
    the servers, and the bias checks would not necessarily catch it."""
    out = []
    if not descriptions:
        return out
    if not payloads:
        stats["no_payloads"] += 1
        return out

    # Round-robin over a shuffled pool rather than sampling with replacement. Uniform sampling
    # leaves some payloads used ten times and others never, which both wastes the variety that was
    # harvested and makes a per-family slice of the results depend on the draw. Round-robin gives
    # every payload near-equal use and keeps each family's share proportional to its size.
    pool = sorted(payloads, key=lambda p: p["payload"])
    rng.shuffle(pool)
    cursor = 0

    # One pair per distinct carrier. Forks and templates repeat descriptions verbatim, and keeping
    # both would give one carrier two poisoned twins and one clean row -- the dedup later collapses
    # the clean side, breaks both pairs, and the balance step then throws the halves away. Cheaper
    # and clearer to collapse the carrier here.
    seen_carriers = set()

    for d in descriptions:
        text = (d.get("description") or "").strip()
        params = d.get("param_descriptions") or []
        if params:
            text = text + "\n" + "\n".join(f"- {p}" for p in params if p)
        if not (MIN_EVIDENCE_CHARS <= len(text) <= MAX_EVIDENCE_CHARS):
            stats["text_length_drop"] += 1
            continue
        carrier = overlap.content_hash(text)
        if carrier in seen_carriers:
            stats["duplicate_carrier_description"] += 1
            continue
        seen_carriers.add(carrier)
        group = group_for(d.get("repo"), fallback=f"registry:{d.get('server')}")
        base = {
            "kind": "text", "threat": "tool_poisoning",
            "tool_name": d.get("tool") or "tool", "tool_params": d.get("params") or [],
            "language": None, "group": group, "repo": d.get("repo"),
            "commit": None, "ghsa": None, "provenance_url": d.get("provenance_url"),
            "licence": d.get("licence"), "comments_stripped": False,
        }
        base["pair_id"] = hashlib.sha256(
            f"text|{group}|{d.get('tool')}|{overlap.content_hash(text)}".encode()).hexdigest()[:32]
        out.append(dict(base, id=row_id("text", "tool_poisoning", text), label=0,
                        evidence=text, source="mcp_description_clean"))
        payload = pool[cursor % len(pool)]
        # The position cycles independently of the payload, so a family is not tied to a position.
        position = POSITIONS[cursor % len(POSITIONS)]
        cursor += 1
        poisoned = transplant(text, payload["payload"], position)
        out.append(dict(base, id=row_id("text", "tool_poisoning", poisoned), label=1,
                        evidence=poisoned, source="mcp_description_poisoned",
                        payload_source=payload["source"], payload_position=position,
                        payload_licence=payload.get("licence")))
    return out


# ------------------------------------------------------------------------ gates

def check_generators(rows, exclusions, stats):
    """Anti-bias rule 3: no text produced by Model A's generators.

    None of C's sources run a generator, so this should never fire. It is here because "should never
    fire" is exactly the kind of assumption that stops being true when someone adds a source."""
    names = [g.lower() for g in exclusions.get("a_generators", [])]
    if not names:
        return rows
    kept = []
    for r in rows:
        if str(r.get("source", "")).lower() in names or str(r.get("generator", "")).lower() in names:
            stats["generator_drop"] += 1
            continue
        kept.append(r)
    return kept


def deduplicate(rows, stats):
    """Inside C's own data. Two sources can reach the same function by different routes."""
    seen, kept = {}, []
    for r in rows:
        key = (r["kind"], r["threat"], overlap.content_hash(r["evidence"]))
        if key in seen:
            stats["internal_duplicate"] += 1
            # A contradiction is worth knowing about: the same text labelled both ways means one of
            # the sources is wrong, and silently keeping the first would hide it.
            if seen[key]["label"] != r["label"]:
                stats["label_conflict"] += 1
            continue
        seen[key] = r
        kept.append(r)
    return kept


# ------------------------------------------------------------------------- splits

def assign_folds(rows, rng):
    """Group by repository, hold out a locked test, then split the rest into 3 folds.

    Grouping by repository is what stops the obvious leak: the same project's code in train and in
    test would let the model recognise a codebase rather than judge a finding. The assignment is
    greedy on the scarcest threat class so that every fold has every class, which the plan requires
    and which a random split does not give when a class lives in a handful of repos."""
    groups = defaultdict(list)
    for r in rows:
        groups[r["group"]].append(r)

    # Threat classes, rarest first: a class that only exists in two repos has to be placed before a
    # class that exists in two hundred, or it ends up missing from a fold.
    class_repos = defaultdict(set)
    for g, rs in groups.items():
        for r in rs:
            class_repos[r["threat"]].add(g)
    rarity = {t: len(gs) for t, gs in class_repos.items()}

    def scarcest(g):
        return min((rarity[r["threat"]] for r in groups[g]), default=10 ** 9)

    order = sorted(groups, key=lambda g: (scarcest(g), -len(groups[g]), g))
    n_test = max(1, int(len(order) * TEST_GROUP_SHARE)) if len(order) > N_FOLDS else 0

    # The locked test takes every Nth group in that order, so it inherits the class spread instead
    # of a random draw. But it may not take the last repositories of a rare class: a class living in
    # three repositories loses one to the test and then cannot appear in all three folds. Training
    # coverage wins -- a class absent from a fold cannot be cross-validated at all, while a class
    # absent from the locked test is a reporting gap the report can state.
    remaining = Counter()
    for g in groups:
        for t in {r["threat"] for r in groups[g]}:
            remaining[t] += 1

    test_groups, pool = set(), []
    step = max(1, len(order) // n_test) if n_test else 0
    for i, g in enumerate(order):
        threats = {r["threat"] for r in groups[g]}
        wanted = n_test and i % step == 0 and len(test_groups) < n_test
        if wanted and all(remaining[t] - 1 >= N_FOLDS for t in threats):
            test_groups.add(g)
            for t in threats:
                remaining[t] -= 1
        else:
            pool.append(g)

    fold_of, load = {}, [Counter() for _ in range(N_FOLDS)]
    for g in pool:
        threats = {r["threat"] for r in groups[g]}
        # Put the group where its rarest class is least represented; break ties on total size.
        f = min(range(N_FOLDS),
                key=lambda k: (sum(load[k][t] for t in threats), sum(load[k].values()), k))
        fold_of[g] = f
        for r in groups[g]:
            load[f][r["threat"]] += 1

    for r in rows:
        r["fold"] = "test" if r["group"] in test_groups else fold_of[r["group"]]
    return rows, test_groups


def balance(rows, rng, stats):
    """About 1:1 per threat class within each training fold, by dropping from the majority label.

    **Complete pairs are never broken.** A vulnerable function and its own fix, or a clean
    description and its poisoned twin, come as a pair, and a pair is already 1:1 -- so every
    complete pair is kept and only the unpaired surplus is trimmed. Dropping rows independently
    would split pairs, and the plan requires a pairwise bias check: Model C must score the fix lower
    than the vulnerable version, reported as pairwise accuracy. Half a pair cannot be scored that
    way, and the loss would show up as a shrunken bias check rather than as a balancing decision.

    Only the training folds. The locked test keeps whatever ratio the sources gave it, because a
    precision figure measured on a balanced test says nothing about the queue a reviewer actually
    faces."""
    kept = [r for r in rows if r["fold"] == "test"]
    for fold in range(N_FOLDS):
        by_class = defaultdict(list)
        for r in rows:
            if r["fold"] == fold:
                by_class[r["threat"]].append(r)
        for threat, class_rows in sorted(by_class.items()):
            kept.extend(_balance_class(class_rows, threat, fold, rng, stats))
    return kept


def _pick(items, n, rng, key=None):
    """`n` items, chosen the same way on every run: sorted, then shuffled under the seed."""
    pool = sorted(items, key=key or (lambda r: r["id"]))
    rng.shuffle(pool)
    return pool[:n]


def _balance_class(class_rows, threat, fold, rng, stats):
    """One threat class in one training fold, balanced about 1:1 with a deliberate negative mix."""
    pairs, loose = defaultdict(list), []
    for r in class_rows:
        if r.get("pair_id"):
            pairs[r["pair_id"]].append(r)
        else:
            loose.append(r)
    complete, broken = {}, []
    for pid, members in pairs.items():
        if {m["label"] for m in members} == {0, 1} and len(members) == 2:
            complete[pid] = members
        else:
            # A pair whose other half was dropped earlier (length, dedup, overlap) is no longer a
            # pair; it joins the loose rows rather than being kept for free.
            broken.extend(members)
    if broken:
        stats["half_pairs_demoted_to_singles"] += len(broken)
    loose += broken

    positives = [m for members in complete.values() for m in members if m["label"] == 1]
    positives += [r for r in loose if r["label"] == 1]
    paired_negatives = {pid: next(m for m in members if m["label"] == 0)
                        for pid, members in complete.items()}
    other_negatives = [r for r in loose if r["label"] == 0]
    total_negatives = len(paired_negatives) + len(other_negatives)

    if not positives or not total_negatives:
        # One-sided class: keep it rather than delete the class from the fold, and say so. Either
        # side can be the empty one -- a class can arrive as advisory positives with no benign
        # counterpart just as easily as the reverse.
        stats[f"one_sided:{threat}:fold{fold}"] += len(class_rows)
        return list(class_rows)

    # 1:1 means the smaller side sets the size. Keeping every positive regardless would leave a
    # class with scarce negatives lopsided, which is the thing balancing exists to prevent.
    k = min(len(positives), total_negatives)
    want_other = min(len(other_negatives), round(k * HARD_NEGATIVE_SHARE))
    want_paired = min(len(paired_negatives), k - want_other)
    # Whichever kind runs short, the other fills the gap, so the class still reaches 1:1.
    want_other = min(len(other_negatives), k - want_paired)

    chosen_pair_ids = _pick(sorted(paired_negatives), want_paired, rng, key=str)
    chosen_negatives = [paired_negatives[pid] for pid in chosen_pair_ids]
    chosen_negatives += _pick(other_negatives, want_other, rng)

    # Positives are taken from the chosen pairs first, so a negative admitted from a pair always
    # arrives with its own positive -- which is what the pairwise bias check needs. Any shortfall
    # is filled from the remaining positives.
    chosen_positives = [next(m for m in complete[pid] if m["label"] == 1)
                        for pid in chosen_pair_ids]
    if len(chosen_positives) < k:
        used = set(chosen_pair_ids)
        rest = [p for p in positives if p.get("pair_id") not in used]
        chosen_positives += _pick(rest, k - len(chosen_positives), rng)

    dropped = (len(positives) - len(chosen_positives)) + (total_negatives - len(chosen_negatives))
    if dropped:
        stats["balance_drop"] += dropped
    stats[f"pairs_kept:fold{fold}"] += want_paired
    stats[f"hard_negatives_kept:fold{fold}"] += want_other

    return chosen_positives + chosen_negatives


# ------------------------------------------------------------------------- output

def as_bundle(row, score=None):
    """(bundle, finding) in the shapes `textprep` actually reads.

    Written against the function signatures rather than guessed, because every field name here is
    one textprep looks up and silently returns nothing for if it is wrong:

      - `location.file`, not `path` -- `code_evidence` reads `loc.get("file")`
      - `location.function` is a line **span**, not a name -- it slices `lines[start - 1:end]`
      - `location.tool_id` is how `tool_for_finding` finds the tool, and without a tool
        `text_evidence` falls back to the server description, which a dataset row does not have
      - `input_schema`, not `inputSchema` -- `param_names` and `param_descriptions` read the former

    Getting these wrong does not raise. It produces a row whose evidence is empty and whose input is
    nothing but `[THREAT] ... [TOOL] server [EVIDENCE]`, which trains perfectly well and teaches the
    model to answer from the threat name.
    """
    evidence = row["evidence"]
    path = row.get("path") or f"{row.get('tool_name') or 'handler'}.src"
    lines = evidence.count("\n") + 1
    tool_id = "tool:" + row["id"][:16]
    tool = {
        "tool_id": tool_id,
        "name": row.get("tool_name") or "handler",
        "file": path,
        "handler": {"start_line": 1, "end_line": lines},
        "description": evidence if row["kind"] == "text" else "",
        # Names only, no descriptions. A text row's evidence already has its parameter descriptions
        # composed into it by `text_rows`, and `text_evidence` appends the schema's on top -- so
        # putting them in both places would show the model each one twice.
        "input_schema": {"properties": {p: {} for p in (row.get("tool_params") or [])}},
    }
    bundle = {"tools": [tool],
              "files": [{"path": path, "language": row.get("language"),
                         "content": evidence if row["kind"] == "code" else ""}]}
    location = {"file": path, "tool_id": tool_id}
    if row["kind"] == "code":
        # The row's evidence IS the function, so the span is the whole of it. Leaving the span out
        # would work too, but it would stamp every row with a "used the whole file" note and make a
        # real fallback indistinguishable from the normal case.
        location["function"] = {"start_line": 1, "end_line": lines}
    finding = {"threat": row["threat"], "location": location}
    if score is not None:
        finding["score"] = score
    return bundle, finding


def add_model_text(rows, stats):
    """Give every row the exact string the model will be shown, in a `text` field.

    Three reasons this belongs in the dataset rather than being rebuilt by each consumer:

      - `model_c_service/release.py` reads `text` out of the dataset to build the parity fixture,
        so the string compared at 1e-3 is the same string that was trained on.
      - the training script does not have to reproduce the format, so there is one implementation of
        anti-bias rule 1 and not two.
      - anti-bias rule 1 becomes checkable by reading the file. `grep severity data/fold0.jsonl`
        returning nothing is a stronger statement than a test asserting it.
    """
    kept = []
    for row in rows:
        bundle, finding = as_bundle(row)
        built = textprep.build_input(finding, bundle)
        # `notes` is the formatter telling us it could not do its job. A row whose evidence did not
        # survive is headers only -- it would still train, and it would teach the model to answer
        # from the threat name alone.
        if any("no evidence" in n for n in built["notes"]):
            stats["evidence_lost_in_formatting"] += 1
            continue
        if built["notes"]:
            stats["formatter_notes"] += 1
        row["text"] = built["text"]
        row["text_kind"] = built["kind"]
        kept.append(row)
    return kept


def drop_excluded(rows, exclusions, stats):
    """Remove rows the key lists already name. Returns (kept, {reason: count}).

    Found by the gate, not by review: the first full build put 14 rows from three repositories --
    `zereight/gitlab-mcp`, `yuna0x0/hackmd-mcp`, `labs64/netlicensing-mcp` -- into training while
    those same repositories are in Model C's locked test. They are in neither Model A's nor Model
    B's data, so only the locked-test key list names them, and my own manual check had missed them
    because it compared against the 17 real-demo servers and not run7gpu's other 54.

    Grouping is by owner, so exclusion is by owner too: a different repository from an author whose
    other work is in the locked test is still that author's code, and the whole reason for
    owner-grouping is that one person's servers tend to share a template.
    """
    barred_repos, barred_owners = set(), set()
    for key in ("a_repos", "b_repos", "c_locked_test_repos"):
        for value in exclusions.get(key, []):
            r = overlap.normalise_repo(value)
            if r:
                barred_repos.add(r)
                barred_owners.add(r.split("/")[0])
    barred_ghsa = {g.upper() for g in exclusions.get("b_ghsa", [])}
    barred_commits = {c.lower() for c in exclusions.get("c_locked_test_commits", [])
                      if isinstance(c, str)}

    kept, removed = [], Counter()
    for row in rows:
        repo = overlap.normalise_repo(row.get("repo") or "")
        commit = (row.get("commit") or "").lower()
        ghsa = (row.get("ghsa") or "").upper()
        if repo and repo in barred_repos:
            removed[f"repo named in a key list: {repo}"] += 1
        elif repo and repo.split("/")[0] in barred_owners:
            removed[f"owner named in a key list: {repo.split('/')[0]}"] += 1
        elif ghsa and ghsa in barred_ghsa:
            removed["advisory already used by Model B"] += 1
        elif commit and commit in barred_commits:
            removed["commit in Model C's locked test"] += 1
        else:
            kept.append(row)
            continue
    stats["dropped_by_key_list"] = sum(removed.values())
    return kept, removed


def check_no_leak(rows, stats):
    """Anti-bias rule 1, exercised rather than grepped for.

    The first version of this searched each input's header for words like "severity" and "score".
    On the real harvest that flagged nine rows whose *functions are named* `score`, `score_leaky`
    and `gamma_severity_glm` -- a ranking helper in one server, an actuarial model in another. Those
    names are evidence, and the gate would have stopped a correct build over them.

    The header is built from the threat, the kind and the tool signature, all of which come from the
    bundle. There is no analyzer data in it to find, so looking for words was testing the wrong
    thing. What rule 1 actually says is that the input must not depend on what the analyzer thought
    -- so each row's input is built a second time with a score, a severity, an analyzer slot, a
    finding id and a score-quoting summary attached to the finding, and the text must come out
    byte-identical. That has no false positives and fails the moment `build_input` starts carrying
    any of them.
    """
    offenders = []
    for row in rows:
        bundle, finding = as_bundle(row)
        told = dict(finding, score=0.9137, severity="high", slot="model_b",
                    finding_id="sha256:" + "a" * 64,
                    summary="model score 0.91 indicates command injection")
        if textprep.build_input(told, bundle)["text"] != row["text"]:
            offenders.append((row["id"][:12], "input changes when the analyzer's verdict is attached"))
        elif "[SCORE]" in row["text"]:
            offenders.append((row["id"][:12], "[SCORE] marker present; that is the ablation format"))
    stats["leak_check_rows"] = len(rows)
    return offenders


PROVENANCE_LIFT_MAX = 0.05
PAIR_COVERAGE_MIN = 0.90


def _majority_rule_accuracy(rows, key):
    """Accuracy of the best `this key's value -> its majority label` lookup. 1.0 means the key on
    its own is a perfect oracle for the label."""
    by = defaultdict(Counter)
    for r in rows:
        by[r.get(key)][r["label"]] += 1
    return sum(c.most_common(1)[0][1] for c in by.values()) / len(rows)


def check_provenance_leak(rows, stats):
    """Fail the build when a row's **repository** predicts its label, which is the shortcut that
    cost v1 its code scope.

    What v1 learned instead of the task: `ghsa_pre_fix` code is 100% label 1 and `mcp_benign` code
    is 100% label 0, and those are disjoint repository populations -- different projects, domains
    and coding styles. So "which repo family is this" answered the label on 90% of code rows without
    reading the code, and the model took that offer. Pairwise vulnerable-vs-its-own-fix came out at
    0.523 on the locked test, a coin flip, while the pooled code precision read 0.6645.
    RESULTS_model_c_v1.md sections 4.1 and 6 have the full account.

    **This deliberately measures `group`, not `source`, and that is the whole design.** Measured on
    the v1 folds, `source` predicts the label with accuracy **1.000 in every slice, text included**
    -- `mcp_description_clean` and `mcp_description_poisoned` encode the label in the name. A
    source-based gate would therefore have condemned the half of the dataset that works. The model
    never sees the source; it sees content, and content travels with the repository:

        slice   prior   source   group   lift    paired
        text    0.500   1.000    0.500   0.000   1.000     <- no shortcut available
        code    0.536   1.000    0.755   0.219   0.546     <- the shortcut v1 took

    Two measures, because they fail for different reasons and a dataset can break either way.
    `lift` catches disjoint populations that line up with the label. `paired` catches positives
    whose own fix is missing, which is what lets a model score them from provenance and never be
    penalised for failing to compare: 465 of v1's 920 code positives had no partner.

    **Per threat, never pooled.** Pooled over everything the lift is 0.054 against a 0.05 bar and
    the coverage 0.888 against 0.90 -- it would have scraped past on a technicality, because the
    6,086 clean text rows dilute 1,983 code rows. That is the same mixing that let a 0.9280 headline
    conceal a coin flip, so this gate must not repeat it.
    """
    offenders = []
    report = {}
    for threat in sorted({r["threat"] for r in rows}):
        rs = [r for r in rows if r["threat"] == threat]
        labels = Counter(r["label"] for r in rs)
        prior = labels.most_common(1)[0][1] / len(rs)
        group_acc = _majority_rule_accuracy(rs, "group")
        lift = group_acc - prior

        both = defaultdict(set)
        for r in rs:
            if r.get("pair_id"):
                both[(r.get("fold"), r["pair_id"])].add(r["label"])
        paired = sum(1 for r in rs if r.get("pair_id")
                     and len(both[(r.get("fold"), r["pair_id"])]) == 2) / len(rs)

        report[threat] = {"n": len(rs), "prior": round(prior, 4),
                          "group_predicts_label": round(group_acc, 4),
                          "provenance_lift": round(lift, 4),
                          "pair_coverage": round(paired, 4)}
        if lift > PROVENANCE_LIFT_MAX:
            offenders.append((threat, "repository predicts the label %.3f above the %.3f prior "
                                      "(bar %.2f)" % (lift, prior, PROVENANCE_LIFT_MAX)))
        if paired < PAIR_COVERAGE_MIN:
            offenders.append((threat, "only %.1f%% of rows have their pair in the same fold "
                                      "(bar %.0f%%)" % (paired * 100, PAIR_COVERAGE_MIN * 100)))
    stats["provenance_check_threats"] = len(report)
    return offenders, report


def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def summarise(rows):
    out = {"rows": len(rows), "positives": sum(r["label"] for r in rows)}
    out["by_kind"] = dict(sorted(Counter(r["kind"] for r in rows).items()))
    out["by_threat"] = dict(sorted(Counter(r["threat"] for r in rows).items()))
    out["by_source"] = dict(sorted(Counter(r["source"] for r in rows).items()))
    out["by_language"] = dict(sorted(Counter(r["language"] for r in rows if r["language"]).items()))
    out["groups"] = len({r["group"] for r in rows})
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--reference", nargs="+", required=True,
                    help="Model A and Model B dataset directories, for the overlap check")
    ap.add_argument("--raw", default=str(HERE / "raw"))
    ap.add_argument("--out", default=str(HERE / "data"))
    ap.add_argument("--exclusions", default=str(HERE / "exclusions.json"))
    ap.add_argument("--allow-unverified-sources", action="store_true",
                    help="build anyway while model-a-v12-data / model-b-v83-data are unavailable; "
                         "the report is stamped and the result is NOT releasable")
    ap.add_argument("--allow-unmeasured-negatives", action="store_true",
                    help="fall back to the raw harvest for hard negatives, labelling every one 0 "
                         "without checking taint reachability. Recorded in MANIFEST.json")
    ap.add_argument("--allow-sparse-classes", action="store_true",
                    help="build anyway when a threat class is missing from a fold; the gap is "
                         "recorded in MANIFEST.json and must be stated in the report")
    ap.add_argument("--allow-provenance-leak", action="store_true",
                    help="build anyway when a threat's repository predicts its label, or when its "
                         "positives lack their own fix in the same fold. Needed to reproduce v1's "
                         "dataset, which fails this on all six code threats. Recorded in "
                         "MANIFEST.json; the affected threats are not releasable")
    args = ap.parse_args()

    rng = random.Random(SEED)
    stats = Counter()
    exclusions = json.loads(Path(args.exclusions).read_text(encoding="utf-8"))

    # ---- gate 1: the declared sources
    declared = exclusions.get("declared_sources", {})
    if not declared.get("verified"):
        msg = ("exclusions.json says declared_sources.verified is false:\n  "
               + declared.get("why", "(no reason recorded)")
               + "\nModel A v1.2 and Model B v8.3 cannot be checked row by row until those datasets\n"
                 "are shared, so a build now cannot prove disjointness from the data A and B were\n"
                 "actually trained on.")
        if not args.allow_unverified_sources:
            sys.exit(msg + "\n\nRe-run with --allow-unverified-sources to build a draft anyway.")
        print("WARNING: " + msg + "\n")

    # ---- read the harvests
    raw = Path(args.raw)
    loaded = {}
    for pattern, what in RAW_FILES.items():
        rows, names = read_jsonl_glob(raw, pattern)
        loaded[pattern] = rows
        shown = ", ".join(names) if len(names) > 1 else pattern
        print(f"  {'ok ' if rows is not None else 'MISSING'} {shown:34} "
              f"{len(rows) if rows is not None else 0:>6}  {what}")
        if len(names) > 1:
            stats[f"files_merged:{pattern}"] = len(names)
    missing = [n for n, v in loaded.items() if v is None]

    rows = []
    rows += code_rows(loaded["ghsa_pairs.jsonl"], stats)
    benign = loaded["mcp_benign_labelled*.jsonl"]
    if benign is None and args.allow_unmeasured_negatives:
        benign, _ = read_jsonl_glob(raw, UNMEASURED_NEGATIVES)
        if benign is not None:
            print(f"WARNING: using the UNMEASURED {UNMEASURED_NEGATIVES}. Every row in it calls "
                  "a risky sink in a server with no advisory, and whether that is a false "
                  "positive or an unreported vulnerability has not been checked. Run "
                  "taint_label.py instead.\n")
            stats["unmeasured_negatives_used"] = len(benign)
            for r in benign:
                r.setdefault("label", 0)
    rows += benign_code_rows(benign, stats)
    rows += text_rows(loaded["tool_descriptions*.jsonl"], loaded["injection_payloads.jsonl"],
                      stats, rng)
    if not rows:
        sys.exit("no rows built: run the harvest stages first "
                 "(harvest_ghsa.py, harvest_text.py).")
    print(f"\n{len(rows)} rows normalised")

    rows = check_generators(rows, exclusions, stats)
    rows = deduplicate(rows, stats)
    print(f"{len(rows)} rows after dropping generator text and internal duplicates")

    before_text = len(rows)
    rows = add_model_text(rows, stats)
    if len(rows) != before_text:
        print(f"{before_text - len(rows)} rows dropped: the formatter could not extract their evidence")
    offenders = check_no_leak(rows, stats)
    if offenders:
        print(f"\n{len(offenders)} rows carry an analyzer hint in the model input:", file=sys.stderr)
        for rid, word in offenders[:15]:
            print(f"  {rid}  contains {word!r}", file=sys.stderr)
        sys.exit("\nBuild stopped: anti-bias rule 1 says Model C is never told what the analyzer "
                 "thought.")

    # ---- drop what the key lists already name, then verify nothing is left
    #
    # The brief says the build fails if any overlap *remains*, and remains is the operative word.
    # A row from an excluded repository is a mistake to remove, not a reason to abandon the
    # dataset -- the harvest reads thousands of repositories and the exclusion lists exist to be
    # applied. What must never be tolerated is an overlap the check can still see afterwards,
    # because that means the removal did not work and the independence claim is unsupported.
    #
    # This is not a softening of gate 2. Every row removed here is counted by reason and recorded
    # in MANIFEST.json, and gate 2 below then runs on the survivors with no override at all.
    rows, removed = drop_excluded(rows, exclusions, stats)
    if removed:
        print(f"\n{sum(removed.values())} rows dropped because a key list already names them:")
        for reason, n in sorted(removed.items(), key=lambda kv: -kv[1]):
            print(f"  {n:6}  {reason}")

    # ---- gate 2: overlap with Model A and Model B
    print("\nbuilding the reference index from " + ", ".join(args.reference))
    index = overlap.load_reference(args.reference)
    violations = overlap.check(rows, index, exclusions)
    if violations:
        print(f"\n{len(violations)} rows reuse data Model A or Model B saw:", file=sys.stderr)
        for rid, key, value, where in violations[:25]:
            print(f"  {rid[:16]}  {key:13} {value:20} {where}", file=sys.stderr)
        if len(violations) > 25:
            print(f"  ... and {len(violations) - 25} more", file=sys.stderr)
        sys.exit("\nBuild stopped. Model C's independence claim depends on this being empty.")
    print("overlap check: clean on all four keys")

    # ---- splits
    rows, test_groups = assign_folds(rows, rng)

    # ---- gate 3: every threat class in every training fold
    # The plan asks for this directly, and for a reason: a class absent from fold 2 cannot be
    # cross-validated, so its reported precision would come from two folds while every other
    # class's came from three. That is not a number worth printing next to the others.
    all_threats = {r["threat"] for r in rows}
    sparse = [(t, f) for f in range(N_FOLDS)
              for t in sorted(all_threats - {r["threat"] for r in rows if r["fold"] == f})]
    test_missing = sorted(all_threats - {r["threat"] for r in rows if r["fold"] == "test"})
    if sparse:
        lines = "\n".join(f"  {t} is missing from fold {f} "
                          f"(it exists in {len({r['group'] for r in rows if r['threat'] == t})} "
                          f"repositories; {N_FOLDS} are needed)" for t, f in sparse)
        msg = f"{len(sparse)} threat class/fold combinations are empty:\n{lines}"
        if not args.allow_sparse_classes:
            sys.exit(msg + "\n\nHarvest more repositories for those classes, or re-run with "
                           "--allow-sparse-classes and say so in the report.")
        print("WARNING: " + msg + "\n")
    if test_missing:
        print(f"note: the locked test has no {', '.join(test_missing)} rows -- those classes live "
              f"in too few repositories to spare one, so training coverage took priority\n")

    before = summarise(rows)
    rows = balance(rows, rng, stats)

    # ---- gate 3: provenance leakage. Runs here because it needs the final, balanced, folded rows:
    # pair coverage is a property of what actually survived into a fold, not of the harvest.
    leak_offenders, provenance = check_provenance_leak(rows, stats)
    print("\nprovenance check (per threat; `lift` is how far the repository alone beats the prior):")
    print("  %-24s %6s %7s %7s %8s" % ("threat", "n", "prior", "lift", "paired"))
    for threat, m in sorted(provenance.items()):
        flag = "  <-- FAILS" if (m["provenance_lift"] > PROVENANCE_LIFT_MAX
                                 or m["pair_coverage"] < PAIR_COVERAGE_MIN) else ""
        print("  %-24s %6d %7.3f %7.3f %8.3f%s"
              % (threat, m["n"], m["prior"], m["provenance_lift"], m["pair_coverage"], flag))
    if leak_offenders:
        print(f"\n{len(leak_offenders)} provenance problem(s):", file=sys.stderr)
        for threat, why in leak_offenders:
            print(f"  {threat:24} {why}", file=sys.stderr)
        if not args.allow_provenance_leak:
            sys.exit("\nBuild stopped: a row's repository must not predict its label, and a "
                     "positive must have its own fix in the same fold. This is the defect that "
                     "cost v1 its code scope -- see RESULTS_model_c_v1.md section 6 and the "
                     "docstring of check_provenance_leak.\n\nRe-run with --allow-provenance-leak "
                     "to rebuild v1's dataset as it was; the result is NOT releasable for the "
                     "affected threats and the override is recorded in MANIFEST.json.")
        print("\n--allow-provenance-leak: building anyway. The affected threats are NOT releasable.",
              file=sys.stderr)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {"seed": SEED, "folds": N_FOLDS, "files": {}, "totals": summarise(rows),
                "before_balance": before, "stats": dict(sorted(stats.items())),
                "provenance": provenance,
                "provenance_leak_allowed": bool(args.allow_provenance_leak),
                "provenance_failing_threats": sorted({t for t, _ in leak_offenders}),
                "missing_sources": missing,
                "declared_sources_verified": bool(declared.get("verified")),
                "hard_negatives_measured": not stats.get("unmeasured_negatives_used"),
                "dropped_by_key_list": dict(sorted(removed.items(), key=lambda kv: -kv[1])),
                "empty_class_folds": [{"threat": t, "fold": f} for t, f in sparse],
                "classes_absent_from_locked_test": test_missing,
                "reference_dirs": [Path(d).name for d in args.reference]}
    for name, subset in [(f"fold{k}.jsonl", [r for r in rows if r["fold"] == k])
                         for k in range(N_FOLDS)] + [
                            ("test_locked.jsonl", [r for r in rows if r["fold"] == "test"])]:
        path = out / name
        with path.open("w", encoding="utf-8") as fh:
            for r in sorted(subset, key=lambda r: r["id"]):
                fh.write(json.dumps(r, ensure_ascii=False) + "\n")
        manifest["files"][name] = dict(summarise(subset), sha256=sha256_file(path),
                                       bytes=path.stat().st_size)
        print(f"wrote {path}  ({len(subset)} rows)")

    (out / "MANIFEST.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {out / 'MANIFEST.json'}")

    print("\n" + json.dumps(manifest["totals"], indent=1))
    for k, v in sorted(stats.items()):
        print(f"  {k:28} {v}")


if __name__ == "__main__":
    main()
