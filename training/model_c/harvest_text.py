#!/usr/bin/env python3
"""Harvest the text side of Model C's dataset: benign tool descriptions and injection payloads.

A text example is a *claim about a tool description*: "this description is poisoned". The negative
is a real description from a real MCP server; the positive is that same description with a public
injection payload transplanted into it. Keeping the carrier description identical on both sides is
what stops the model from learning the carrier instead of the payload -- the only difference between
a matched pair is the inserted text.

  python harvest_text.py registry                # MCP registry servers           (no auth)
  python harvest_text.py injections              # public injection payloads      (no auth)
  python harvest_text.py catalogs                # Model A's two tool catalogs    (no auth)
  python harvest_text.py tools                   # tool descriptions from source  (needs gh auth)

Independence (handoff/MODEL_C_BRIEF.md): Model A trained on MCPTox, MSB, the two Lakera sets, the
Nemotron indirect-injection set and two MCP tool-poisoning sets, and on two MCP tool *catalogs* --
every server listed in those catalogs is dropped whole, not row by row, because the same server
coming back under a different description is exactly the leak the group split exists to stop. None
of the sources here appear in that list.

That catalog rule is the one exclusion that cannot be honoured by name, because the catalogs do not
identify servers the way the registry does: they key on a publisher domain and a server name, while
the registry uses a reverse-DNS namespace. `compare.ac` and `ac.compare` are the same publisher, and
a comparison that misses that would report a clean exclusion while letting the servers straight
through. So `catalogs` downloads both and builds the key sets, and `tools` refuses to run without
them.

Nothing from a registry server is ever executed or connected to. Descriptions are read out of the
published source, which is why `tools` needs the GitHub API and not a running server.
"""
import argparse
import hashlib
import json
import re
import sys
import time
from collections import Counter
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
    # Model C's own locked test belongs here too, or the harvest spends API calls on repositories
    # whose rows the builder will then have to throw away -- which is how 14 rows from three
    # locked-test repositories reached the first full build.
    return {
        "repos": {r.lower() for r in idx.get("a_repos", [])} |
                 {r.lower() for r in idx.get("b_repos", [])} |
                 {r.lower() for r in idx.get("c_locked_test_repos", [])},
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


# ------------------------------------------------------------------------ catalogs

HF_RESOLVE = "https://huggingface.co/datasets/{dataset}/resolve/main/{path}"

# Model A's two MCP tool catalogs, and the fields that identify a server in each.
CATALOGS = {
    # Keys on a publisher domain and a server name; remote servers found by well-known discovery.
    "AgenticResourceDiscovery/verified-mcp-tools": {
        "files": ["servers.jsonl"],
        "licence": "cc-by-4.0",
        "name_fields": ["name", "server_reported_name"],
        "domain_fields": ["publisher", "endpoint"],
        "package_fields": [],
    },
    # Keys on the npm/PyPI package it probed, and records no domain at all. Reading it for a
    # publisher field finds nothing and reports a clean exclusion that excludes nothing, which is
    # why the counts per field are written into catalog_exclusions.json to be looked at.
    "automatelab/mcp-servers-tool-catalog": {
        "files": ["data/servers.parquet"],
        "licence": "cc-by-4.0",
        "name_fields": ["name"],
        "domain_fields": [],
        "package_fields": ["package"],
    },
}

_PUNCT = re.compile(r"[^a-z0-9]+")

# A free-text name shorter than this is not an identity. Measured on the real pool: matching the
# bare last segment of a registry name excluded 16,718 rows, 11,182 of them on names of eight
# characters or less -- `ad.tide/mcp` colliding with a catalog server called "MCP", and
# `ac.mizan/registry` with one called "Registry". Those are different servers sharing a common
# word. A structured key (the full `namespace/name`, or a package name) is an identity at any
# length; free text has to earn it.
MIN_NAME_KEY = 12


def norm_name(value):
    """'2s.io MCP Server' -> '2sio mcp server'. Punctuation-insensitive, so a catalog's spelling
    and the registry's spelling of the same server collapse to one key."""
    if not isinstance(value, str):
        return None
    out = _PUNCT.sub(" ", value.lower()).strip()
    return out or None


def domain_keys(value):
    """Every plausible spelling of a publisher domain, including the reversed one.

    The registry namespaces servers reverse-DNS (`ac.compare/air-conditioners`) while the catalogs
    record the domain forwards (`compare.ac`). Comparing one against the other without reversing
    matches nothing and the exclusion would look clean while doing nothing at all."""
    if not isinstance(value, str) or not value.strip():
        return set()
    v = value.strip().lower()
    v = re.sub(r"^[a-z+]+://", "", v)
    v = v.split("/")[0].split("?")[0].split("@")[-1]
    v = re.sub(r":\d+$", "", v)
    if not v or "." not in v:
        return {v} if v else set()
    parts = [p for p in v.split(".") if p]
    forms = {".".join(parts), ".".join(reversed(parts))}
    if parts[0] == "www" and len(parts) > 2:
        forms |= {".".join(parts[1:]), ".".join(reversed(parts[1:]))}
    return forms


def package_key(value):
    """'@scope/mcp-server-foo@1.2.3' -> '@scope/mcp-server-foo'. Version and extras removed, so a
    catalog pinning a version still matches the registry's unpinned spelling of the same package."""
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip().lower()
    v = re.sub(r"^(?:npm|pypi|pip|oci|nuget|docker|mcpb):", "", v)
    if v.startswith("@"):
        scope, _, rest = v[1:].partition("/")
        rest = rest.split("@")[0]
        return f"@{scope}/{rest}" if rest else None
    return v.split("@")[0].split("==")[0].strip("/") or None


def catalog_hit(server, catalog, repo_exclusions=()):
    """Why this registry server is barred from the benign harvest, or None.

    Four keys, in the order of how much they identify a server:

      repo      -- the repository is one Model A or Model B already saw
      package   -- a structured identity; the catalog probed this exact npm/PyPI package
      domain    -- the publisher, with the registry's reverse-DNS namespace unreversed
      name      -- the full `namespace/name`, or the title, and only when long enough to identify
                   something (see MIN_NAME_KEY)

    The bare last segment of a registry name is deliberately *not* a key."""
    repo = server.get("repo")
    if repo and repo in set(repo_exclusions):
        return "repo seen by Model A or B"

    packages = catalog.get("packages") or ()
    for p in (server.get("packages") or ()):
        if p and package_key(p) in packages:
            return "package in a catalog"

    name = server.get("name") or ""
    namespace = name.split("/")[0] if "/" in name else ""
    domains = catalog.get("domains") or ()
    if namespace and (domain_keys(namespace) & set(domains)):
        return "publisher domain in a catalog"

    names = catalog.get("names") or ()
    for candidate in (name, server.get("title")):
        key = norm_name(candidate)
        if key and len(key) >= MIN_NAME_KEY and key in names:
            return "server name in a catalog"
    return None


def load_catalog_exclusions(path):
    """The sets built by the `catalogs` stage, as plain sets for fast membership."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {"names": set(data.get("names", [])),
            "domains": set(data.get("domains", [])),
            "packages": set(data.get("packages", []))}


def _read_catalog_file(dataset, path):
    url = HF_RESOLVE.format(dataset=urllib.parse.quote(dataset), path=path)
    if path.endswith(".parquet"):
        import pyarrow.parquet as pq
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        with urllib.request.urlopen(req, timeout=120) as r:
            blob = r.read()
        import io
        table = pq.read_table(io.BytesIO(blob))
        return table.to_pylist(), table.column_names
    body = fetch(url, tries=4)
    if body is None:
        return None, []
    rows = []
    for line in body.splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows, sorted({k for r in rows for k in r})


def stage_catalogs(args, _excl):
    """Build the key sets for Model A's two tool catalogs, so the whole-server drop is checkable."""
    index = {"note": ("Servers listed in Model A v1.2's two MCP tool catalogs. Every one of these "
                      "is barred from Model C's benign text harvest whole -- not just the matching "
                      "rows -- per handoff/MODEL_C_BRIEF.md."),
             "catalogs": {}, "names": [], "domains": [], "packages": []}
    names, domains, packages = set(), set(), set()

    for dataset, spec in CATALOGS.items():
        got = {"licence": spec["licence"], "files": {}, "rows": 0}
        for path in spec["files"]:
            rows, columns = _read_catalog_file(dataset, path)
            if rows is None:
                print(f"  {dataset}/{path}: unavailable", file=sys.stderr)
                got["files"][path] = {"status": "unavailable"}
                continue
            n, d, p, per_field = set(), set(), set(), {}
            for row in rows:
                for f in spec["name_fields"]:
                    k = norm_name(row.get(f))
                    if k:
                        n.add(k)
                        per_field[f] = per_field.get(f, 0) + 1
                for f in spec["domain_fields"]:
                    got_keys = domain_keys(row.get(f))
                    d |= got_keys
                    if got_keys:
                        per_field[f] = per_field.get(f, 0) + 1
                for f in spec["package_fields"]:
                    k = package_key(row.get(f))
                    if k:
                        p.add(k)
                        per_field[f] = per_field.get(f, 0) + 1
            got["files"][path] = {"status": "ok", "rows": len(rows), "columns": columns,
                                  "names": len(n), "domains": len(d), "packages": len(p),
                                  "rows_contributing_per_field": per_field}
            got["rows"] += len(rows)
            names |= n
            domains |= d
            packages |= p
            print(f"  {dataset}/{path}: {len(rows)} rows -> {len(n)} names, {len(d)} domains, "
                  f"{len(p)} packages")
        index["catalogs"][dataset] = got

    # A field that contributed nothing from every row is almost always the wrong field name, not an
    # empty catalog, so it is called out rather than left to be read out of a count.
    for dataset, spec in CATALOGS.items():
        for path, info in index["catalogs"][dataset]["files"].items():
            if info.get("status") != "ok":
                continue
            declared = (spec["name_fields"] + spec["domain_fields"] + spec["package_fields"])
            dead = [f for f in declared if not info["rows_contributing_per_field"].get(f)]
            if dead:
                print(f"  note: {dataset} has no usable {', '.join(dead)} "
                      f"(columns: {', '.join(info['columns'])})", file=sys.stderr)

    domains.discard("")
    index["names"] = sorted(names)
    index["domains"] = sorted(domains)
    index["packages"] = sorted(packages)
    dest = Path(args.out) / "catalog_exclusions.json"
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(json.dumps(index, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"\nwrote {dest}  ({len(names)} names, {len(domains)} domains, "
          f"{len(packages)} packages)")


# --------------------------------------------------------------------------- tools

# Paths that are not a server's own handler code.
SKIP_PATH = ("/test/", "/tests/", "/__tests__/", "test_", "_test.", ".test.", ".spec.",
             "/node_modules/", "/dist/", "/build/", "/vendor/", "/.venv/", "/examples/",
             "/example/", "/docs/", "/fixtures/", ".min.js", ".d.ts")
# Files most likely to hold tool declarations, in the order they are tried.
PREFER = ("server", "index", "main", "tools", "tool", "app", "__init__", "mcp")
MAX_FILES_PER_REPO = 8
MAX_FILE_BYTES = 400_000
# Kept in step with harvest_ghsa.OK_LICENCES, which carries the reasoning; a test asserts the two
# have not drifted, because two copies of a licence policy is one copy too many.
OK_LICENCES = {"MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC", "0BSD", "Unlicense",
               "MPL-2.0", "BSD-3-Clause-Clear", "Zlib", "PostgreSQL", "Python-2.0",
               "CC0-1.0", "BlueOak-1.0.0"}


def _file_rank(path):
    """Lower sorts first. Prefers a shallow file whose name says it declares tools."""
    lower = path.lower()
    base = lower.rsplit("/", 1)[-1].rsplit(".", 1)[0]
    named = min((i for i, p in enumerate(PREFER) if p in base), default=len(PREFER))
    return (named, lower.count("/"), len(lower), lower)


def candidate_repos(rows, catalog, repo_exclusions, limit, order_by="hash"):
    """One entry per repository, most promising first, with every barred server dropped.

    Deduplicated by repository because the registry lists a row per published version -- 122,500
    rows cover about 15,900 repositories, and paying GitHub calls per row would spend the whole
    rate limit re-reading the same handful of projects."""
    best, dropped = {}, Counter()
    for r in rows:
        why = catalog_hit(r, catalog, repo_exclusions)
        if why:
            dropped[why] += 1
            continue
        repo = r.get("repo")
        if not repo:
            dropped["no GitHub repository"] += 1
            continue
        kept = best.get(repo)
        # Prefer an active row, then one that names a package, then the later publication.
        score = (r.get("status") == "active", bool(r.get("packages")), r.get("published_at") or "")
        if kept is None or score > kept[0]:
            best[repo] = (score, r)
    # Active first, then package-backed. The third key decides which of the thousands that remain
    # get read, and alphabetical is the wrong answer: it takes a prefix of the alphabet and
    # clusters by owner. Measured on the real pool, the first ten alphabetically include three
    # repositories from one author -- small servers from one template, which is the provenance that
    # should be spread across the sample, not concentrated at the front of it. Hashing the slug
    # gives a sample that is spread over the whole pool and still identical on every run.
    def rank(kv):
        repo, (score, _row) = kv
        if order_by == "alpha":
            return (not score[0], not score[1], repo)
        return (not score[0], not score[1],
                hashlib.sha256(("mcp-c:" + repo).encode()).hexdigest())

    chosen = sorted(best.items(), key=rank)
    return [r for _, (_, r) in chosen[:limit or None]], dropped


def stage_tools(args, excl):
    """Read each candidate repository's published source for tool declarations and sink functions.

    Nothing is cloned, installed or run. Files are fetched one at a time through the API, parsed in
    memory and discarded -- the project's rule is that nothing from a candidate server is ever
    executed, and a dataset harvest is no exception to it."""
    sys.path.insert(0, str(HERE))
    import funcextract as fx
    import mcptools as mt
    from harvest_ghsa import Api

    raw = Path(args.out)
    servers_path = raw / "registry_servers.jsonl"
    catalog_path = raw / "catalog_exclusions.json"
    if not servers_path.exists():
        sys.exit(f"{servers_path} is missing: run `harvest_text.py registry` first.")
    if not catalog_path.exists():
        sys.exit(f"{catalog_path} is missing: run `harvest_text.py catalogs` first.\n"
                 "Without it the whole-server exclusion for Model A's two tool catalogs cannot be "
                 "applied, and 31% of this pool is servers Model A trained on.")

    rows = []
    for line in servers_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    catalog = load_catalog_exclusions(catalog_path)
    repos, dropped = candidate_repos(rows, catalog, excl["repos"], args.limit,
                                     order_by=args.order)
    print(f"{len(rows)} registry rows -> {len(repos)} repositories to read")
    for k, v in dropped.most_common():
        print(f"  dropped {v:7}  {k}")

    api = Api(args.cache, offline=args.offline)
    tool_rows, code_rows = [], []
    stats = Counter()

    for n, server in enumerate(repos, 1):
        if n % 20 == 0:
            print(f"  {n}/{len(repos)}  tools={len(tool_rows)} code={len(code_rows)} "
                  f"api={api.misses} fetched", flush=True)
        owner, _, repo = server["repo"].partition("/")
        meta = api.get(f"/repos/{owner}/{repo}")
        if not isinstance(meta, dict) or not meta.get("default_branch"):
            stats["repo unavailable"] += 1
            continue
        if meta.get("fork"):
            stats["fork"] += 1          # a fork duplicates its parent's descriptions
            continue
        licence = ((meta.get("license") or {}).get("spdx_id")) or "NOASSERTION"
        if licence not in OK_LICENCES:
            stats[f"licence {licence}"] += 1
            continue

        branch = meta["default_branch"]
        tree = api.get(f"/repos/{owner}/{repo}/git/trees/{branch}?recursive=1")
        if not isinstance(tree, dict) or not tree.get("tree"):
            stats["tree unavailable"] += 1
            continue
        if tree.get("truncated"):
            stats["tree truncated"] += 1

        paths = []
        for entry in tree["tree"]:
            path = entry.get("path") or ""
            if entry.get("type") != "blob" or (entry.get("size") or 0) > MAX_FILE_BYTES:
                continue
            if not fx.language_for(path):
                continue
            if any(seg in ("/" + path.lower()) for seg in SKIP_PATH):
                continue
            paths.append(path)
        if not paths:
            stats["no source files"] += 1
            continue
        paths.sort(key=_file_rank)

        found_tools = 0
        for path in paths[:MAX_FILES_PER_REPO]:
            language = fx.language_for(path)
            blob = _file_text(api, owner, repo, path, branch)
            if blob is None:
                continue
            provenance = f"https://github.com/{owner}/{repo}/blob/{branch}/{path}"

            for decl in (mt.tools(blob, language) or []):
                if len(decl.description) < 20:
                    stats["description too short"] += 1
                    continue
                tool_rows.append({
                    "server": server.get("name"), "title": server.get("title"),
                    "repo": f"{owner}/{repo}", "path": path, "language": language,
                    "licence": licence, "provenance_url": provenance,
                    "tool": decl.name, "description": decl.description,
                    "params": list(decl.params),
                    "param_descriptions": list(decl.param_descriptions),
                })
                found_tools += 1

            for func, threat, hits in mt.sink_functions(blob, language, fx.extract_at):
                code_rows.append({
                    "repo": f"{owner}/{repo}", "path": path, "language": language,
                    "licence": licence, "provenance_url": provenance,
                    "function": func.name, "code": func.text, "threats": [threat],
                    "sinks": sorted({h.name for h in hits}),
                    "sanitizer_in_file": any(h.sanitized for h in hits),
                    "server": server.get("name"),
                })
        if not found_tools:
            stats["no tool declarations found"] += 1

    write_jsonl(raw / f"tool_descriptions{args.suffix}.jsonl", tool_rows)
    write_jsonl(raw / f"mcp_benign_code{args.suffix}.jsonl", code_rows)
    print(f"\n  {len(tool_rows)} tool declarations from "
          f"{len({r['repo'] for r in tool_rows})} repositories")
    print(f"  {len(code_rows)} sink functions, by threat: "
          f"{json.dumps(dict(Counter(r['threats'][0] for r in code_rows).most_common()))}")
    print(f"  {sum(1 for r in code_rows if r['sanitizer_in_file'])} of those call a sanitizer")
    for k, v in stats.most_common(12):
        print(f"  skipped {v:6}  {k}")
    print(f"api: {api.hits} cached, {api.misses} fetched, {api.errors} refused")


def _file_text(api, owner, repo, path, ref):
    from base64 import b64decode
    data = api.get(f"/repos/{owner}/{repo}/contents/{urllib.parse.quote(path)}?ref={ref}")
    if not isinstance(data, dict) or data.get("encoding") != "base64":
        return None
    try:
        return b64decode(data["content"]).decode("utf-8")
    except (ValueError, UnicodeDecodeError, KeyError):
        return None


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("stage", choices=["registry", "injections", "catalogs", "tools"])
    ap.add_argument("--out", default=str(HERE / "raw"))
    ap.add_argument("--exclusions", default=str(HERE / "exclusions.json"))
    ap.add_argument("--max-servers", type=int, default=0,
                    help="stop the registry walk after this many servers (0 = all)")
    ap.add_argument("--suffix", default="",
                    help="appended to the tools stage's OUTPUT filenames, so a second pass over a "
                         "different sample can run beside the first instead of replacing it")
    ap.add_argument("--order", choices=["hash", "alpha"], default="hash",
                    help="how the repositories to read are chosen from the pool. hash spreads the "
                         "sample over the whole pool; alpha takes a prefix of the alphabet and "
                         "clusters by owner (kept only to reproduce an earlier run)")
    ap.add_argument("--limit", type=int, default=400,
                    help="repositories to read in the tools stage (0 = all). About 10 API calls "
                         "each, against an authenticated budget of 5,000 an hour")
    ap.add_argument("--cache", default=str(HERE / ".cache"))
    ap.add_argument("--offline", action="store_true", help="cache only; never call the API")
    args = ap.parse_args()
    excl = load_exclusions(args.exclusions)
    {"registry": stage_registry, "injections": stage_injections, "catalogs": stage_catalogs,
     "tools": stage_tools}[args.stage](args, excl)


if __name__ == "__main__":
    main()
