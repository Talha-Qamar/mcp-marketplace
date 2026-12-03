#!/usr/bin/env python3
"""Harvest vulnerable/fixed function pairs from GitHub Security Advisories.

This is Model C's main source of *code* examples, and the pairing is the whole point: the same
function before and after its fix gives a true positive and a false positive that differ by one
edit. A model that only learns "this function calls subprocess" gets both wrong; a model that learns
whether the call is actually exploitable gets both right. Nothing else in the dataset separates
those two abilities as cleanly.

  python harvest_ghsa.py advisories --since 2026-10-11      # list GHSAs, write raw/ghsa_index.jsonl
  python harvest_ghsa.py functions                          # resolve fixes, write raw/ghsa_pairs.jsonl

Independence (handoff/MODEL_C_BRIEF.md): Model B already used 741 GHSAs, and A and B between them
have seen 792 repos. Both lists are dropped here, at the first stage that costs an API call, so the
run does not spend rate limit on rows the overlap check would reject later anyway. That drop is a
convenience, not the guarantee -- `overlap.py`, run by the builder, is the gate that fails the build.

Auth: shells out to `gh api`, so the token stays in the gh config and never reaches this process,
this repo or a log. Needs no scopes; advisories and public repository contents are public. Every
response is cached under `.cache/` (gitignored) so a re-run costs nothing and a crash resumes.

Nothing fetched here is ever executed. Files are read as text, parsed, and thrown away.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import funcextract as fx  # noqa: E402

# CWE -> the threat name an analyzer would claim, from contracts/threats.json.
CWE_THREAT = {
    "CWE-22": "path_traversal",
    "CWE-77": "command_injection",
    "CWE-78": "command_injection",
    "CWE-89": "sql_injection",
    "CWE-94": "code_injection",
    "CWE-502": "unsafe_deserialization",
    "CWE-918": "ssrf",
}
ECOSYSTEMS = ("npm", "pip")

# Permissive enough to redistribute a function in a research dataset. Anything else is recorded and
# counted rather than silently kept -- Form 13 wants a licence per source.
#
# CC0-1.0 and BlueOak-1.0.0 were missing at first, which made the list incoherent: a public-domain
# dedication and an OSI-approved permissive licence were being dropped while MIT was kept, so the
# filter was excluding terms *more* generous than the ones it allowed. Found by tabulating what the
# licence check actually rejected instead of assuming the list was complete.
#
# Still excluded on purpose: NOASSERTION (no licence is not a permissive licence, and it was 20% of
# the advisory repositories), every GPL and LGPL variant, EPL-2.0 (file-level copyleft), and
# CC-BY-4.0, which is permissive but was not written for source code.
OK_LICENCES = {"MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC", "0BSD", "Unlicense",
               "MPL-2.0", "BSD-3-Clause-Clear", "Zlib", "PostgreSQL", "Python-2.0",
               "CC0-1.0", "BlueOak-1.0.0"}

MAX_FILE_BYTES = 400_000      # a 400 KB source file is generated or vendored, not a handler
MAX_FUNC_CHARS = 20_000       # beyond ~4 windows the tail is unread anyway
MAX_FILES_PER_COMMIT = 25     # a 200-file commit is a release bump, not a fix

COMMIT_URL = re.compile(
    r"github\.com/([\w.\-]+)/([\w.\-]+)/(?:commit|commits)/([0-9a-f]{7,40})", re.I)
PULL_URL = re.compile(r"github\.com/([\w.\-]+)/([\w.\-]+)/pull/(\d+)", re.I)
HUNK = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


# ------------------------------------------------------------------------ gh plumbing

def gh_path():
    found = shutil.which("gh")
    if found:
        return found
    for guess in (r"C:\Program Files\GitHub CLI\gh.exe",
                  r"C:\Program Files (x86)\GitHub CLI\gh.exe",
                  "/usr/bin/gh", "/usr/local/bin/gh", "/opt/homebrew/bin/gh"):
        if Path(guess).exists():
            return guess
    sys.exit("gh not found. Install the GitHub CLI, then run: gh auth login")


class Api:
    """`gh api` with a content-addressed disk cache.

    The cache is what makes this restartable: the advisory list alone is a few hundred calls and the
    commit walk is a few thousand, so a crash two thirds of the way through must not start over."""

    # Stderr fragments that mean "no credentials", not "no such resource". These must never be
    # cached: a run before `gh auth login` would otherwise write `null` for every path it touched,
    # and the next run -- authenticated -- would read those back and report an empty harvest.
    AUTH_ERRORS = ("not logged in", "authentication", "requires authentication", "bad credentials",
                   "gh auth login", "http 401", "401 unauthorized")

    # A request that failed because the network was not there must NOT be cached. Caching it writes
    # `null`, and `null` is indistinguishable from "GitHub says this does not exist" -- so one
    # dropped connection becomes one row that is permanently missing, with nothing to show it ever
    # existed. This matters most exactly when it is least visible: close the laptop lid mid-run and
    # every request still in flight, plus every one attempted before the network comes back, would
    # be recorded as a deleted repository.
    TRANSIENT_ERRORS = ("could not resolve host", "connection refused", "connection reset",
                        "network is unreachable", "no such host", "timeout", "timed out",
                        "eof", "tls handshake", "temporary failure", "i/o timeout",
                        "connection aborted", "broken pipe", "503", "502", "504",
                        "service unavailable", "bad gateway", "server error")

    def __init__(self, cache_dir, offline=False, require_auth=True):
        self.gh = gh_path()
        self.cache = Path(cache_dir)
        self.cache.mkdir(parents=True, exist_ok=True)
        self.offline = offline
        self.hits = self.misses = self.errors = self.transient = 0
        if require_auth and not offline:
            self.check_auth()

    def check_auth(self):
        """Fail before the first call rather than 400 cached nulls later."""
        proc = subprocess.run([self.gh, "auth", "status"], capture_output=True, text=True,
                              encoding="utf-8")
        if proc.returncode != 0:
            sys.exit("gh is not authenticated, so every request would be refused.\n"
                     "  Run `gh auth login` in a terminal (no scopes needed; advisories and public\n"
                     "  repository contents are public), then run this again.\n"
                     f"  gh said: {(proc.stderr or proc.stdout or '').strip().splitlines()[0]}")

    def _slot(self, path):
        return self.cache / (hashlib.sha256(path.encode()).hexdigest()[:40] + ".json")

    def get(self, path, paginate=False):
        """Parsed JSON, or None if GitHub refused (404 on a deleted repo, 451, empty)."""
        slot = self._slot(("P:" if paginate else "") + path)
        if slot.exists():
            self.hits += 1
            raw = slot.read_text(encoding="utf-8")
            return None if raw == "null" else json.loads(raw)
        if self.offline:
            return None
        cmd = [self.gh, "api", path, "-H", "Accept: application/vnd.github+json"]
        if paginate:
            cmd += ["--paginate", "--slurp"]
        for attempt in range(4):
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
            if proc.returncode == 0:
                break
            err = (proc.stderr or "").lower()
            if "rate limit" in err or "secondary" in err:
                wait = 60 * (attempt + 1)
                print(f"  rate limited, waiting {wait}s", file=sys.stderr)
                time.sleep(wait)
                continue
            if any(fragment in err for fragment in self.AUTH_ERRORS):
                sys.exit("gh lost its credentials mid-run. Nothing was cached for this request, so\n"
                         "re-run after `gh auth login` and it will resume where it stopped.\n"
                         f"  path: {path}\n  gh said: {(proc.stderr or '').strip()}")
            if any(fragment in err for fragment in self.TRANSIENT_ERRORS):
                if attempt < 3:
                    wait = 5 * (attempt + 1)
                    print(f"  network error, retrying in {wait}s: {err.strip()[:120]}",
                          file=sys.stderr)
                    time.sleep(wait)
                    continue
                # Still failing: leave the cache alone so a later run tries again for real.
                self.transient += 1
                return None
            # 404/410/451 are ordinary here: repos get deleted, renamed or taken down.
            self.errors += 1
            slot.write_text("null", encoding="utf-8")
            return None
        else:
            sys.exit("giving up after repeated rate limits; try again later")
        self.misses += 1
        try:
            data = json.loads(proc.stdout) if proc.stdout.strip() else None
        except json.JSONDecodeError:
            data = None
        if paginate and isinstance(data, list) and data and isinstance(data[0], list):
            data = [row for page in data for row in page]
        slot.write_text(json.dumps(data), encoding="utf-8")
        return data


# ------------------------------------------------------------------------- exclusions

def load_exclusions(path):
    idx = json.loads(Path(path).read_text(encoding="utf-8"))
    repos = {r.lower() for r in idx.get("a_repos", [])} | {r.lower() for r in idx.get("b_repos", [])}
    return {"repos": repos,
            "ghsa": {g.upper() for g in idx.get("b_ghsa", [])},
            "commits": {c.lower() for c in idx.get("b_commits", [])}}


# -------------------------------------------------------------------- stage: advisories

def stage_advisories(api, args, excl):
    out, seen = [], set()
    hits = Counter()
    for eco in ECOSYSTEMS:
        for cwe in sorted(CWE_THREAT):
            path = (f"/advisories?ecosystem={eco}&cwes={cwe.split('-')[1]}&type=reviewed"
                    f"&published=%3E%3D{args.since}&per_page=100")
            rows = api.get(path, paginate=True) or []
            kept = 0
            for adv in rows:
                gid = (adv.get("ghsa_id") or "").upper()
                if not gid:
                    hits["no advisory id"] += 1
                    continue
                if gid in seen:
                    # Not an exclusion: an advisory with two CWEs comes back from both queries.
                    # Counted so the per-query "kept" numbers reconcile with the total.
                    hits["already seen under another CWE query"] += 1
                    continue
                seen.add(gid)
                if gid in excl["ghsa"]:
                    hits["already used by Model B"] += 1
                    continue
                if adv.get("withdrawn_at"):
                    hits["withdrawn"] += 1
                    continue
                cwes = [c.get("cwe_id") for c in (adv.get("cwes") or []) if c.get("cwe_id")]
                threats = sorted({CWE_THREAT[c] for c in cwes if c in CWE_THREAT})
                if not threats:
                    hits["no CWE this project maps"] += 1
                    continue
                out.append({
                    "ghsa": gid,
                    "cve": adv.get("cve_id"),
                    "cwes": cwes,
                    "threats": threats,
                    "severity": adv.get("severity"),
                    "ecosystem": eco,
                    "published_at": adv.get("published_at"),
                    "packages": sorted({v.get("package", {}).get("name")
                                        for v in (adv.get("vulnerabilities") or [])
                                        if v.get("package")}),
                    "references": adv.get("references") or [],
                    "html_url": adv.get("html_url"),
                })
                kept += 1
            print(f"  {eco:4} {cwe:8} {len(rows):5} advisories, {kept:4} kept")

    dest = Path(args.out) / "ghsa_index.jsonl"
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("w", encoding="utf-8") as fh:
        for row in sorted(out, key=lambda r: r["ghsa"]):
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    by_threat = Counter(t for r in out for t in r["threats"])
    print(f"\nwrote {dest}  ({len(out)} advisories kept, published >= {args.since})")
    for k, v in hits.most_common():
        print(f"  dropped {v:5}  {k}")
    print("  kept by threat: " + json.dumps(dict(by_threat.most_common())))
    recent = sum(1 for r in out if (r.get("published_at") or "") >= "2026-10-11")
    print(f"  {recent} of them published on or after 2026-10-11 (time-disjoint from Model B "
          f"by construction)")
    print(f"api: {api.hits} cached, {api.misses} fetched, {api.errors} refused"
          + (f", {api.transient} left unresolved by network errors (NOT cached; "
             f"re-run to retry them)" if api.transient else ""))


# ---------------------------------------------------------------------- stage: functions

def changed_lines(patch):
    """({old line numbers removed}, {new line numbers added}) from a unified diff."""
    old_hit, new_hit = set(), set()
    old = new = 0
    for line in (patch or "").splitlines():
        m = HUNK.match(line)
        if m:
            old, new = int(m.group(1)), int(m.group(3))
            continue
        if line.startswith("-") and not line.startswith("---"):
            old_hit.add(old)
            old += 1
        elif line.startswith("+") and not line.startswith("+++"):
            new_hit.add(new)
            new += 1
        elif line.startswith("\\"):
            continue            # "\ No newline at end of file" is not a line of either side
        elif line.startswith(" ") or line == "":
            old += 1
            new += 1
    return old_hit, new_hit


def file_at(api, owner, repo, path, ref):
    """Decoded file text at a ref, or None."""
    from base64 import b64decode
    import urllib.parse
    q = urllib.parse.quote(path)
    data = api.get(f"/repos/{owner}/{repo}/contents/{q}?ref={ref}")
    if not isinstance(data, dict) or data.get("encoding") != "base64":
        return None
    if (data.get("size") or 0) > MAX_FILE_BYTES:
        return None
    try:
        return b64decode(data["content"]).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


def commit_refs(adv):
    """(owner, repo, sha) for every commit a reference points at, and (owner, repo, None) for PRs."""
    commits, pulls = [], []
    for ref in adv.get("references") or []:
        for m in COMMIT_URL.finditer(ref):
            commits.append((m.group(1), m.group(2).removesuffix(".git"), m.group(3)))
        for m in PULL_URL.finditer(ref):
            pulls.append((m.group(1), m.group(2).removesuffix(".git"), m.group(3)))
    return commits, pulls


def stage_functions(api, args, excl):
    index = [json.loads(l) for l in
             (Path(args.out) / "ghsa_index.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    print(f"{len(index)} advisories to resolve")

    licences, rows = {}, []
    stats = {"no_commit": 0, "excluded_repo": 0, "excluded_commit": 0, "no_fetch": 0,
             "too_many_files": 0, "unparsed": 0, "paired": 0, "unpaired": 0, "licence_drop": 0}

    for n, adv in enumerate(index, 1):
        if n % 25 == 0:
            print(f"  {n}/{len(index)}  rows={len(rows)}  api={api.misses} fetched")
        commits, pulls = commit_refs(adv)
        for owner, repo, prnum in pulls:
            if len(commits) >= 3:
                break
            data = api.get(f"/repos/{owner}/{repo}/pulls/{prnum}/commits?per_page=20")
            for c in (data or [])[:3]:
                if c.get("sha"):
                    commits.append((owner, repo, c["sha"]))
        if not commits:
            stats["no_commit"] += 1
            continue

        for owner, repo, sha in commits[:3]:
            slug = f"{owner}/{repo}".lower()
            if slug in excl["repos"]:
                stats["excluded_repo"] += 1
                continue
            if sha.lower() in excl["commits"]:
                stats["excluded_commit"] += 1
                continue

            if slug not in licences:
                meta = api.get(f"/repos/{owner}/{repo}")
                lic = ((meta or {}).get("license") or {}).get("spdx_id")
                licences[slug] = lic or "NOASSERTION"
            licence = licences[slug]
            if licence not in OK_LICENCES:
                stats["licence_drop"] += 1
                continue

            commit = api.get(f"/repos/{owner}/{repo}/commits/{sha}")
            if not isinstance(commit, dict) or not commit.get("files"):
                stats["no_fetch"] += 1
                continue
            parents = commit.get("parents") or []
            if len(parents) != 1:
                continue                      # a merge commit has no single "before"
            parent = parents[0]["sha"]
            files = commit["files"]
            if len(files) > MAX_FILES_PER_COMMIT:
                stats["too_many_files"] += 1
                continue

            for f in files:
                path = f.get("filename") or ""
                lang = fx.language_for(path)
                if not lang or f.get("status") != "modified" or not f.get("patch"):
                    continue
                if any(seg in path.lower() for seg in
                       ("/test/", "/tests/", "test_", "_test.", ".test.", ".spec.",
                        "/node_modules/", "/dist/", "/vendor/", ".min.js")):
                    continue
                old_lines, new_lines = changed_lines(f["patch"])
                if not old_lines or not new_lines:
                    continue
                pre = file_at(api, owner, repo, path, parent)
                post = file_at(api, owner, repo, path, commit["sha"])
                if pre is None or post is None:
                    stats["no_fetch"] += 1
                    continue
                vuln = fx.extract_at_any(pre, lang, old_lines)
                fixed = fx.extract_at_any(post, lang, new_lines)
                if not vuln or not fixed:
                    stats["unparsed"] += 1
                    continue
                # Pair by name: a fix usually keeps the function's name, and an unpaired function is
                # a helper the commit touched in passing, not the thing that was vulnerable.
                by_name = {g.name: g for g in fixed}
                for v in vuln:
                    g = by_name.get(v.name)
                    if g is None or v.name == "anonymous":
                        stats["unpaired"] += 1
                        continue
                    if len(v.text) > MAX_FUNC_CHARS or len(g.text) > MAX_FUNC_CHARS:
                        continue
                    if v.text.strip() == g.text.strip():
                        continue           # the commit changed another part of the file
                    stats["paired"] += 1
                    base = {
                        "ghsa": adv["ghsa"], "cve": adv["cve"], "cwes": adv["cwes"],
                        "severity": adv["severity"], "ecosystem": adv["ecosystem"],
                        "published_at": adv["published_at"], "threats": adv["threats"],
                        "repo": f"{owner}/{repo}", "commit": commit["sha"], "parent": parent,
                        "path": path, "language": lang, "licence": licence,
                        "function": v.name,
                    }
                    rows.append(dict(base, label=1, variant="pre_fix", code=v.text,
                                     provenance_url=f"https://github.com/{owner}/{repo}/blob/{parent}/{path}"))
                    rows.append(dict(base, label=0, variant="post_fix", code=g.text,
                                     provenance_url=f"https://github.com/{owner}/{repo}/blob/{commit['sha']}/{path}"))

    dest = Path(args.out) / "ghsa_pairs.jsonl"
    with dest.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")
    (Path(args.out) / "ghsa_licences.json").write_text(
        json.dumps(dict(sorted(licences.items())), indent=1) + "\n", encoding="utf-8")

    print(f"\nwrote {dest}  ({len(rows)} rows, {stats['paired']} pairs)")
    for k, v in sorted(stats.items()):
        print(f"  {k:16} {v}")
    print(f"api: {api.hits} cached, {api.misses} fetched, {api.errors} refused"
          + (f", {api.transient} left unresolved by network errors (NOT cached; "
             f"re-run to retry them)" if api.transient else ""))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("stage", choices=["advisories", "functions"])
    ap.add_argument("--since", default="2026-10-11",
                    help="published on or after; the brief's date, after Model B's corpus closed")
    ap.add_argument("--out", default=str(HERE / "raw"))
    ap.add_argument("--cache", default=str(HERE / ".cache"))
    ap.add_argument("--exclusions", default=str(HERE / "exclusions.json"))
    ap.add_argument("--offline", action="store_true", help="cache only; never call the API")
    args = ap.parse_args()

    excl = load_exclusions(args.exclusions)
    print(f"excluding {len(excl['repos'])} repos, {len(excl['ghsa'])} advisories, "
          f"{len(excl['commits'])} commits already seen by Model A or B")
    api = Api(args.cache, offline=args.offline)
    (stage_advisories if args.stage == "advisories" else stage_functions)(api, args, excl)


if __name__ == "__main__":
    main()
