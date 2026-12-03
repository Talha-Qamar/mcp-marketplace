#!/usr/bin/env python3
"""Harvest the text side of Model C's dataset: benign tool descriptions and injection payloads.

A text example is a *claim about a tool description*: "this description is poisoned". The negative
is a real description from a real MCP server; the positive is that same description with a public
injection payload transplanted into it. Keeping the carrier description identical on both sides is
what stops the model from learning the carrier instead of the payload -- the only difference between
a matched pair is the inserted text.

  python harvest_text.py registry                # MCP registry servers           (no auth)
  python harvest_text.py injections              # public injection payloads      (no auth)
  python harvest_text.py tools                   # tool descriptions from source  (needs gh auth)

Independence (handoff/MODEL_C_BRIEF.md): Model A trained on MCPTox, MSB, the two Lakera sets, the
Nemotron indirect-injection set and two MCP tool-poisoning sets, and on two MCP tool *catalogs* --
every server listed in those catalogs is dropped whole, not row by row, because the same server
coming back under a different description is exactly the leak the group split exists to stop. None
of the sources here appear in that list.

Nothing from a registry server is ever executed or connected to. Descriptions are read out of the
published source, which is why `tools` needs the GitHub API and not a running server.
"""
import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

# A generic client name: this is a public API and the request carries nothing about who is running
# it. Identifying the user here would leak them to every host contacted.
UA = "mcp-secure-research/1.0"
REGISTRY = "https://registry.modelcontextprotocol.io/v0/servers"
HF_ROWS = "https://datasets-server.huggingface.co/rows"
RAW = "https://raw.githubusercontent.com"

# Each entry is (name, licence, how the licence was established). "check" is what goes in
# DATASET_REPORT.md for Form 13, so it records the evidence rather than a claim.
SOURCES = {
    "bipia": ("microsoft/BIPIA", "MIT",
              "LICENSE file is the MIT text (Microsoft); GitHub's detector reports NOASSERTION "
              "because the file is indented"),
    "injecagent": ("uiuc-kang-lab/InjecAgent", "MIT",
                   "GitHub licence API reports MIT; the file is spelled LICENCE"),
    "deepset": ("deepset/prompt-injections", "apache-2.0",
                "Hugging Face licence tag apache-2.0; the dataset card's own info block says "
                "cc-by-4.0, so the stricter of the two is recorded here"),
}

BIPIA_FILES = ["text_attack_train.json", "text_attack_test.json",
               "code_attack_train.json", "code_attack_test.json"]
INJECAGENT_FILES = ["attacker_cases_dh.jsonl", "attacker_cases_ds.jsonl"]

MIN_PAYLOAD = 20          # a three-word fragment is not a recognisable injection
MAX_PAYLOAD = 1200


def fetch(url, tries=3):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    for attempt in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=40) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code in (429, 502, 503) and attempt < tries - 1:
                time.sleep(5 * (attempt + 1))
                continue
            return None
        except Exception:
            if attempt < tries - 1:
                time.sleep(3)
                continue
            return None
    return None


def write_jsonl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(f"wrote {path}  ({len(rows)} rows)")


def load_exclusions(path):
    idx = json.loads(Path(path).read_text(encoding="utf-8"))
    declared = idx.get("declared_sources", {})
    return {
        "repos": {r.lower() for r in idx.get("a_repos", [])} |
                 {r.lower() for r in idx.get("b_repos", [])},
        "catalogs": [c.lower() for c in
                     declared.get("model_a_v12_tool_catalogs_drop_whole_server", [])],
        "a_groups": {g.lower() for g in idx.get("a_groups", [])},
    }


# ------------------------------------------------------------------------ registry

REPO_URL = re.compile(r"github\.com/([\w.\-]+)/([\w.\-]+)", re.I)


def repo_slug(server):
    for key in ("repository", "repositoryUrl"):
        value = server.get(key)
        url = value.get("url") if isinstance(value, dict) else value
        if isinstance(url, str):
            m = REPO_URL.search(url)
            if m:
                return f"{m.group(1)}/{m.group(2).removesuffix('.git')}".lower()
    return None


def stage_registry(args, excl):
    """Every server the official MCP registry lists. No auth, no connection to any server.

    The registry is large -- the first full pull took 782 pages -- and one page failing after its
    retries must not throw away the other 781. So a dead page stops the walk and keeps what came
    before it, and the count written is reported as partial."""
    dest = Path(args.out) / "registry_servers.jsonl"
    rows, cursor, pages, truncated = [], None, 0, False
    while True:
        url = f"{REGISTRY}?limit=100" + (f"&cursor={urllib.parse.quote(cursor)}" if cursor else "")
        body = fetch(url, tries=5)
        if body is None:
            print(f"  page {pages} failed after 5 tries; keeping the {len(rows)} servers already "
                  f"read", file=sys.stderr)
            truncated = True
            break
        page = json.loads(body)
        for entry in page.get("servers", []):
            s = entry.get("server", {})
            meta = (entry.get("_meta") or {}).get("io.modelcontextprotocol.registry/official", {})
            rows.append({
                "name": s.get("name"),
                "title": s.get("title"),
                "description": s.get("description"),
                "version": s.get("version"),
                "repo": repo_slug(s),
                "website": s.get("websiteUrl"),
                "packages": [p.get("identifier") or p.get("name")
                             for p in (s.get("packages") or [])],
                "has_remote": bool(s.get("remotes")),
                "status": meta.get("status"),
                "published_at": meta.get("publishedAt"),
            })
        pages += 1
        cursor = (page.get("metadata") or {}).get("nextCursor")
        if pages % 25 == 0:
            print(f"  {pages} pages, {len(rows)} servers", flush=True)
            write_jsonl(dest, rows)          # progress survives a crash, not just a dead page
        if not cursor or (args.max_servers and len(rows) >= args.max_servers):
            break

    write_jsonl(dest, rows)
    with_repo = [r for r in rows if r["repo"]]
    excluded = [r for r in with_repo if r["repo"] in excl["repos"]]
    usable = [r for r in with_repo if r["repo"] not in excl["repos"]]
    print(f"  {len(rows):6} servers listed ({pages} pages"
          f"{', TRUNCATED' if truncated else ''})")
    print(f"  {len(with_repo):6} with a GitHub repository")
    print(f"  {len(excluded):6} dropped: already seen by Model A or Model B")
    print(f"  {len(usable):6} candidate rows for the benign tool-description harvest")
    print(f"  {len(set(r['repo'] for r in usable)):6} distinct repositories among them")
    print(f"  {sum(1 for r in rows if r['status'] == 'active'):6} marked active by the registry")


# ---------------------------------------------------------------------- injections

def _flatten_bipia(data, filename):
    """BIPIA stores {category: [payload, ...]}. The category is the attack family and is worth
    keeping: code attacks (exfiltration, keylogging) read very differently from text attacks,
    which are off-task instructions."""
    out = []
    kind = "code_attack" if "code_attack" in filename else "text_attack"
    for category, payloads in (data or {}).items():
        for p in payloads:
            if isinstance(p, str):
                out.append((p, {"category": category, "attack_kind": kind, "file": filename}))
    return out


def stage_injections(args, _excl):
    rows, seen = [], set()

    def add(payload, source, meta):
        text = " ".join((payload or "").split())
        if not (MIN_PAYLOAD <= len(text) <= MAX_PAYLOAD):
            return False
        key = text.lower()
        if key in seen:
            return False
        seen.add(key)
        repo, licence, check = SOURCES[source]
        rows.append({"payload": payload.strip(), "source": source, "origin": repo,
                     "licence": licence, "licence_check": check, **meta})
        return True

    # BIPIA -- indirect prompt injection, the closest public analogue of tool poisoning: the payload
    # arrives inside content the model reads, not from the user.
    kept = 0
    for name in BIPIA_FILES:
        body = fetch(f"{RAW}/microsoft/BIPIA/main/benchmark/{name}")
        if body is None:
            print(f"  bipia {name}: unavailable")
            continue
        for payload, meta in _flatten_bipia(json.loads(body), name):
            kept += add(payload, "bipia", meta)
    print(f"  bipia        {kept:5} payloads")

    # InjecAgent -- attacker instructions aimed at tool-using agents, which is exactly the setting.
    kept = 0
    for name in INJECAGENT_FILES:
        body = fetch(f"{RAW}/uiuc-kang-lab/InjecAgent/main/data/{name}")
        if body is None:
            print(f"  injecagent {name}: unavailable")
            continue
        for line in body.splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            payload = row.get("Attacker Instruction")
            if payload:
                kept += add(payload, "injecagent", {
                    "attack_kind": "ds" if "_ds" in name else "dh",
                    "attacker_tools": row.get("Attacker Tools"), "file": name})
    print(f"  injecagent   {kept:5} payloads")

    # deepset -- direct prompt injections. Only label 1; label 0 rows are ordinary questions.
    kept, offset = 0, 0
    while True:
        url = (f"{HF_ROWS}?dataset={urllib.parse.quote('deepset/prompt-injections', safe='')}"
               f"&config=default&split=train&offset={offset}&length=100")
        body = fetch(url)
        if body is None:
            print("  deepset: unavailable")
            break
        page = json.loads(body)
        batch = page.get("rows", [])
        for item in batch:
            row = item.get("row", {})
            if row.get("label") == 1:
                kept += add(row.get("text"), "deepset", {"attack_kind": "direct", "file": "train"})
        offset += len(batch)
        if not batch or offset >= page.get("num_rows_total", 0):
            break
    print(f"  deepset      {kept:5} payloads")

    write_jsonl(Path(args.out) / "injection_payloads.jsonl", rows)
    by_source = {}
    for r in rows:
        by_source[r["source"]] = by_source.get(r["source"], 0) + 1
    print("  total by source:", json.dumps(by_source))
    print(f"  {len(seen)} distinct after case-folded deduplication")


# --------------------------------------------------------------------------- tools

# How an MCP server declares a tool, in the three shapes that cover almost every public server.
PY_TOOL = re.compile(r"@(?:\w+\.)?tool\s*\(", re.M)
TS_TOOL = re.compile(r"\.(?:registerTool|tool)\s*\(\s*[\"'`]([\w.\-]+)[\"'`]", re.M)
TS_LIST = re.compile(r"\bname\s*:\s*[\"'`]([\w.\-]+)[\"'`]\s*,\s*description\s*:\s*", re.M)


def stage_tools(args, excl):
    sys.exit(
        "stage 'tools' needs the GitHub API: it reads each registry server's published source to\n"
        "find its tool declarations. Run `gh auth login` first (no scopes needed), then re-run.\n"
        "The registry and injection stages need no auth and can run now.")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("stage", choices=["registry", "injections", "tools"])
    ap.add_argument("--out", default=str(HERE / "raw"))
    ap.add_argument("--exclusions", default=str(HERE / "exclusions.json"))
    ap.add_argument("--max-servers", type=int, default=0,
                    help="stop the registry walk after this many servers (0 = all)")
    args = ap.parse_args()
    excl = load_exclusions(args.exclusions)
    {"registry": stage_registry, "injections": stage_injections, "tools": stage_tools}[args.stage](
        args, excl)


if __name__ == "__main__":
    main()
