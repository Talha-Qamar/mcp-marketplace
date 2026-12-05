#!/usr/bin/env python3
"""Decide, by measurement, whether a harvested MCP function is really a false positive.

  python taint_label.py                 # raw/mcp_benign_code.jsonl -> raw/mcp_benign_labelled.jsonl

The hard negatives are the most valuable rows in Model C's code set and the easiest to get wrong.
The harvest finds functions that *call* a risky sink -- `subprocess.run`, `fs.readFile`,
`cursor.execute` -- in MCP servers with no advisory against them, and the plan labels those as false
positives. That label rests on an assumption: that a published server with no advisory is not
actually vulnerable. MCP servers are famously under-audited, and Mid-1 found real problems in them,
so the assumption is weak. Labelling a genuine `os.system(tool_input)` as "safe" would teach Model C
to approve exactly what it exists to catch.

So this asks the project's own analyzers instead, and splits three ways:

  not_reachable          tool input never reaches the sink (literal arguments, a parameterized
                         query, a helper nothing calls) -> label 0, a true false positive, and the
                         best kind: a lexical scanner still flags it
  sanitized              it reaches the sink but through `shlex.quote`, `execFile` with an array,
                         `path.resolve` + containment -> label 0, and a harder negative
  reachable_unsanitized  it looks genuinely exploitable -> **excluded**, not labelled either way.
                         Calling it 0 would teach the model to approve real vulnerabilities; calling
                         it 1 would assert a vulnerability nobody has confirmed. Dropping it and
                         counting it is the only honest option.

**Whole files, not functions.** Both analyzers resolve sink names through the file's imports. A
function on its own loses them: the TS analyzer cannot resolve `cp.execSync` without the `require`
and reports nothing, and the Python one misses aliased imports like `sp.run`. Either way the row
comes back falsely clean, on precisely the rows where it matters. The whole file comes from the
harvest's API cache, so this costs no requests.
"""
import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(REPO / "ast_taint_analyzer" / "src"))

NOT_REACHABLE = "not_reachable"
SANITIZED = "sanitized"
EXPLOITABLE = "reachable_unsanitized"
UNKNOWN = "unknown"
ERROR = "error"

# Only the first two are usable as hard negatives.
HARD_NEGATIVE = (NOT_REACHABLE, SANITIZED)

BLOB = re.compile(r"github\.com/[^/]+/[^/]+/blob/([^/]+)/(.+)$")


def branch_and_path(provenance_url):
    m = BLOB.search(provenance_url or "")
    return (m.group(1), m.group(2)) if m else (None, None)


def locate(whole, snippet):
    """(start_line, end_line) of `snippet` inside `whole`, 1-based, or None.

    The harvest stores an exact line slice, so this is a line-window match rather than a fuzzy
    search. Returning None is correct and expected when the default branch has moved on since the
    file was fetched."""
    if not whole or not snippet:
        return None
    w = whole.split("\n")
    s = snippet.split("\n")
    if not s or len(s) > len(w):
        return None
    first = s[0]
    for i, line in enumerate(w):
        if line == first and w[i:i + len(s)] == s:
            return i + 1, i + len(s)
    return None


# --------------------------------------------------------------------------- python

def python_verdict(whole, start, end):
    from ast_taint import analyze_source
    try:
        fa = analyze_source(whole, "candidate.py", all_functions=True)
    except Exception as e:                       # a parse failure is not a clean bill of health
        return ERROR, {"error": str(e)[:200]}
    if not fa.parse_ok:
        return ERROR, {"error": (fa.error or "parse failed")[:200]}
    hits = []
    for tool in fa.tools:
        for h in tool.hits:
            if start <= h.lineno <= end:
                hits.append(h)
    if not hits:
        return NOT_REACHABLE, {"tools_in_file": len(fa.tools)}
    detail = {"hits": [{"sink": h.sink_name,
                        "category": getattr(h.category, "value", str(h.category)),
                        "severity": getattr(h.severity, "name", str(h.severity)),
                        "source_param": h.source_param, "sanitized": bool(h.sanitized),
                        "hops": h.n_hops} for h in hits]}
    return (SANITIZED if all(h.sanitized for h in hits) else EXPLOITABLE), detail


# ----------------------------------------------------------------------------- js/ts

def js_verdicts(requests, node="node"):
    """One call to node for the whole batch -- a process per row would dominate the runtime."""
    if not requests:
        return {}
    script = HERE / "node" / "ts_verdict.js"
    payload = "\n".join(json.dumps(r) for r in requests) + "\n"
    try:
        proc = subprocess.run([node, str(script)], input=payload, capture_output=True,
                              text=True, encoding="utf-8", timeout=1800)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {r["id"]: (ERROR, {"error": f"node: {type(e).__name__}"}) for r in requests}
    if proc.returncode != 0:
        return {r["id"]: (ERROR, {"error": (proc.stderr or "")[-300:]}) for r in requests}
    out = {}
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        out[row["id"]] = (row.get("verdict") or ERROR, row.get("detail"))
    return out


# ------------------------------------------------------------------------------ main

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--raw", default=str(HERE / "raw"))
    ap.add_argument("--cache", default=str(HERE / ".cache"))
    ap.add_argument("--node", default="node")
    ap.add_argument("--in", dest="infile", default=None)
    ap.add_argument("--out", dest="outfile", default=None)
    args = ap.parse_args()

    raw = Path(args.raw)
    if args.infile:
        jobs = [(Path(args.infile),
                 Path(args.outfile) if args.outfile
                 else raw / "mcp_benign_labelled.jsonl")]
    else:
        # One output per input, so a second harvest pass over a different sample of repositories is
        # labelled too instead of being silently left unmeasured -- and the builder, which reads
        # every mcp_benign_labelled*.jsonl, then sees both.
        jobs = [(p, raw / p.name.replace("mcp_benign_code", "mcp_benign_labelled"))
                for p in sorted(raw.glob("mcp_benign_code*.jsonl"))]
    if not jobs:
        sys.exit(f"no mcp_benign_code*.jsonl in {raw}: run `harvest_text.py tools` first.")
    if len(jobs) > 1:
        print(f"{len(jobs)} harvest passes to label: "
              + ", ".join(src.name for src, _ in jobs) + "\n")
    for src, dst in jobs:
        label_one(src, dst, args)


def label_one(src, dst, args):

    from harvest_ghsa import Api
    api = Api(args.cache, offline=True, require_auth=False)

    rows = [json.loads(l) for l in src.read_text(encoding="utf-8").splitlines() if l.strip()]
    print(f"{len(rows)} harvested sink functions")

    stats = Counter()
    pending_js, done = [], []

    for row in rows:
        branch, path = branch_and_path(row.get("provenance_url"))
        owner_repo = row.get("repo") or ""
        whole = None
        if branch and path and "/" in owner_repo:
            owner, _, repo = owner_repo.partition("/")
            import urllib.parse
            data = api.get(f"/repos/{owner}/{repo}/contents/"
                           f"{urllib.parse.quote(path)}?ref={branch}")
            if isinstance(data, dict) and data.get("encoding") == "base64":
                from base64 import b64decode
                try:
                    whole = b64decode(data["content"]).decode("utf-8")
                except (ValueError, UnicodeDecodeError, KeyError):
                    whole = None
        if whole is None:
            stats["file not in cache"] += 1
            done.append((row, UNKNOWN, {"why": "whole file unavailable; imports unknown"}))
            continue

        span = locate(whole, row.get("code") or "")
        if span is None:
            stats["function not found in the file"] += 1
            done.append((row, UNKNOWN, {"why": "could not locate the function in the file"}))
            continue
        start, end = span

        if row.get("language") == "python":
            verdict, detail = python_verdict(whole, start, end)
            done.append((row, verdict, detail))
        elif row.get("language") in ("javascript", "typescript"):
            pending_js.append({"id": row["id"] if "id" in row else
                               f"{owner_repo}:{path}:{start}",
                               "path": path, "language": row["language"], "content": whole,
                               "start_line": start, "end_line": end,
                               "function": row.get("function")})
            done.append((row, None, {"_js_id": pending_js[-1]["id"]}))
        else:
            done.append((row, UNKNOWN, {"why": f"no analyzer for {row.get('language')}"}))

    if pending_js:
        print(f"asking the TS analyzer about {len(pending_js)} functions")
        verdicts = js_verdicts(pending_js, args.node)
        for i, (row, verdict, detail) in enumerate(done):
            if verdict is None:
                got = verdicts.get(detail["_js_id"])
                done[i] = (row, got[0], got[1]) if got else (row, ERROR, {"why": "no verdict"})

    with dst.open("w", encoding="utf-8") as fh:
        kept = 0
        for row, verdict, detail in done:
            stats[verdict] += 1
            out = dict(row, taint_verdict=verdict, taint_detail=detail)
            if verdict in HARD_NEGATIVE:
                out["label"] = 0
                kept += 1
            else:
                out["label"] = None          # the builder drops rows with no label
            fh.write(json.dumps(out, ensure_ascii=False) + "\n")

    print(f"\nwrote {dst}")
    total = sum(stats[v] for v in (NOT_REACHABLE, SANITIZED, EXPLOITABLE, UNKNOWN, ERROR))
    for v in (NOT_REACHABLE, SANITIZED, EXPLOITABLE, UNKNOWN, ERROR):
        n = stats[v]
        share = f"{100 * n / total:.1f}%" if total else "-"
        mark = "  -> hard negative" if v in HARD_NEGATIVE else "  -> excluded"
        print(f"  {v:22} {n:6}  {share:>6}{mark}")
    print(f"\n  {kept} usable hard negatives of {len(rows)} harvested")
    for k in sorted(k for k in stats if k not in
                    (NOT_REACHABLE, SANITIZED, EXPLOITABLE, UNKNOWN, ERROR)):
        print(f"  note: {k}: {stats[k]}")
    if stats[EXPLOITABLE]:
        print(f"\n  {stats[EXPLOITABLE]} functions have tool input reaching the sink with no "
              "sanitizer on the path,\n  and were excluded rather than labelled either way. That "
              "is not a count of confirmed\n  vulnerabilities -- most are MEDIUM file-path and URL "
              "sinks, which are ambiguous by\n  nature. What it establishes is only that nothing "
              "here supports calling them false\n  positives, which is all that was needed. They "
              "stay in the output with label null, as\n  the unlabelled triage set "
              "RESULTS_model_c_v1.md should score the model against.")


if __name__ == "__main__":
    main()
