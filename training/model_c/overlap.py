"""The four-key overlap check: proof that Model C's data is disjoint from A's and B's.

  python overlap.py --reference <A_v1> <A_v11> <B_v8> --candidates <file.jsonl> [--report out.md]

Anti-bias rule 2 (handoff/FINAL1_PLAN.md section 3): Model C's training data must be disjoint from
Model A's and Model B's training **and** test data, deduplicated by

  1. repo URL            exact, after normalisation (host, .git suffix and case dropped)
  2. commit SHA          exact, 40-hex, recovered from provenance URLs where not a field
  3. normalised-code     sha256 of the code with whitespace collapsed -- catches a reformat
  4. word 5-gram Jaccard >= 0.8, which catches a near-duplicate that keys 1-3 miss

and **the builder fails if any overlap remains**. `check()` returns violations; `main()` exits
non-zero when there are any. Nothing here silently drops a row: a violation is an error, because a
row that slips through does not announce itself later -- it just quietly makes Model C agree with
the model it is supposed to audit.

Key 4 is the expensive one. An exact all-pairs Jaccard over ~100k reference rows is not affordable,
so this uses MinHash with LSH banding: 128 permutations in 16 bands of 8, which makes a pair with
Jaccard >= 0.8 almost certain to be retrieved and keeps the exact comparison for the handful of
candidates LSH returns. The exact Jaccard is still what decides -- LSH only chooses what to compare,
so the threshold is honest and a near-miss is never counted as a hit.

Python's hash() is salted per process, so every hash here is sha256-derived: the same corpus must
produce the same report on every machine and in every run, or the check is not evidence of anything.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

import numpy as np

NUM_PERM = 128
BANDS, ROWS = 16, 8          # 16 * 8 = 128; retrieval threshold ~ (1/16)^(1/8) = 0.69 < 0.80
JACCARD_THRESHOLD = 0.80
NGRAM = 5
MERSENNE = (1 << 61) - 1

WORD = re.compile(r"[A-Za-z0-9_]+")
WS = re.compile(r"\s+")
HEX40 = re.compile(r"\b[0-9a-f]{40}\b")

# Fields that may carry the text or code of a row, in the order they are preferred.
#
# `evidence` must come before `text`, and that ordering is load-bearing. Model C's rows carry both:
# `evidence` is the handler or description, while `text` is the full model input with the
# `[THREAT] ... [KIND] ... [TOOL] ... [EVIDENCE]` header in front of it. Preferring `text` meant
# hashing the header too, so a candidate's hash could never equal the hash of the same code in
# Model A's or Model B's data -- keys 3 and 4 silently stopped matching for every code row the
# moment `text` was added, while still reporting clean.
#
# Model A's and Model B's own rows have no `evidence`, so they still resolve to `code` or `text`.
TEXT_FIELDS = ("model_code", "normalized_code", "code", "evidence", "text")
REPO_FIELDS = ("repo", "repo_url", "group")
COMMIT_FIELDS = ("commit", "commit_sha")
URL_FIELDS = ("provenance_url", "url", "html_url")


# ---------------------------------------------------------------------------
# Key extraction
# ---------------------------------------------------------------------------

def normalise_repo(value):
    """'https://github.com/Owner/Name.git', 'repo:Owner/Name', 'Owner/Name' -> 'owner/name'."""
    if not isinstance(value, str) or not value.strip():
        return None
    v = value.strip()
    if v.startswith("repo:"):
        v = v[5:]
    v = re.sub(r"^(https?://|git@)", "", v)
    v = re.sub(r"^github\.com[:/]", "", v)
    v = re.sub(r"\.git$", "", v)
    parts = [p for p in v.split("/") if p]
    if len(parts) < 2:
        return None
    # The FIRST two segments, not the last two. A provenance URL is
    # owner/name/blob/<sha>/src/x.ts, so taking the last two returns 'src/x.ts' and the row looks
    # like a repo nobody has seen. Model B's rows carry an explicit `repo`, so this only bites on
    # advisory-sourced candidates -- which is precisely what Model C's own harvest produces.
    return (parts[0] + "/" + re.sub(r"\.git$", "", parts[1])).lower()


def row_repo(row):
    for f in REPO_FIELDS:
        r = normalise_repo(row.get(f))
        if r:
            return r
    for f in URL_FIELDS:
        r = normalise_repo(row.get(f))
        if r:
            return r
    return None


def row_commit(row):
    for f in COMMIT_FIELDS:
        v = row.get(f)
        if isinstance(v, str) and HEX40.fullmatch(v.strip().lower()):
            return v.strip().lower()
    for f in URL_FIELDS:
        v = row.get(f)
        if isinstance(v, str):
            m = HEX40.search(v.lower())
            if m:
                return m.group(0)
    return None


def row_text(row):
    for f in TEXT_FIELDS:
        v = row.get(f)
        if isinstance(v, str) and v.strip():
            return v
    return None


def content_hash(text):
    """sha256 of the text with all whitespace runs collapsed: a pure reformat hashes the same."""
    return hashlib.sha256(WS.sub(" ", text).strip().encode("utf-8")).hexdigest()


def shingles(text):
    """Word 5-grams as 64-bit ints. Fewer than 5 words -> the single whole-text token, so short
    descriptions are still comparable instead of silently having no shingles and matching nothing."""
    words = WORD.findall(text.lower())
    if len(words) < NGRAM:
        grams = [" ".join(words)] if words else []
    else:
        grams = [" ".join(words[i:i + NGRAM]) for i in range(len(words) - NGRAM + 1)]
    out = {int.from_bytes(hashlib.sha256(g.encode()).digest()[:8], "big") for g in grams}
    return out


# ---------------------------------------------------------------------------
# MinHash + LSH
# ---------------------------------------------------------------------------

def _permutations(seed=0):
    rng = np.random.default_rng(seed)
    a = rng.integers(1, MERSENNE, size=NUM_PERM, dtype=np.uint64)
    b = rng.integers(0, MERSENNE, size=NUM_PERM, dtype=np.uint64)
    return a, b


def minhash(shingle_set, a, b):
    if not shingle_set:
        return np.full(NUM_PERM, np.uint64(MERSENNE), dtype=np.uint64)
    h = np.fromiter(shingle_set, dtype=np.uint64, count=len(shingle_set))
    # (a*h + b) mod (2^61 - 1), vectorised over permutations. Python ints would be exact but far
    # too slow; uint64 wraps, which is fine -- a hash only has to be consistent, not arithmetic.
    vals = (np.outer(h, a) + b) % np.uint64(MERSENNE)
    return vals.min(axis=0).astype(np.uint64)


def band_keys(sig):
    return [hashlib.sha256(sig[i * ROWS:(i + 1) * ROWS].tobytes()).hexdigest()[:16]
            for i in range(BANDS)]


def jaccard(x, y):
    if not x and not y:
        return 1.0
    return len(x & y) / len(x | y)


# ---------------------------------------------------------------------------
# The index
# ---------------------------------------------------------------------------

class ReferenceIndex:
    """Everything Model C must not reuse, keyed four ways."""

    def __init__(self):
        self.repos, self.commits, self.hashes = {}, {}, {}
        self.buckets = {}          # band key -> [row_id]
        self.shingles = {}         # row_id -> shingle set
        self.a, self.b = _permutations()
        self.n = 0

    def add(self, row_id, row, origin):
        self.n += 1
        repo = row_repo(row)
        if repo:
            self.repos.setdefault(repo, (row_id, origin))
        commit = row_commit(row)
        if commit:
            self.commits.setdefault(commit, (row_id, origin))
        text = row_text(row)
        if text is None:
            return
        self.hashes.setdefault(content_hash(text), (row_id, origin))
        sh = shingles(text)
        self.shingles[row_id] = sh
        for key in band_keys(minhash(sh, self.a, self.b)):
            self.buckets.setdefault(key, []).append(row_id)

    def near_duplicate(self, text):
        """(reference_row_id, jaccard) for the closest reference row at or above the threshold."""
        sh = shingles(text)
        seen, best = set(), (None, 0.0)
        for key in band_keys(minhash(sh, self.a, self.b)):
            for rid in self.buckets.get(key, ()):
                if rid in seen:
                    continue
                seen.add(rid)
                j = jaccard(sh, self.shingles.get(rid, set()))
                if j > best[1]:
                    best = (rid, j)
        return best if best[1] >= JACCARD_THRESHOLD else (None, best[1])


def load_reference(dirs):
    index = ReferenceIndex()
    for d in dirs:
        root = Path(d)
        for f in sorted(root.glob("*.jsonl")):
            origin = f"{root.name}/{f.stem}"
            with f.open(encoding="utf-8") as fh:
                for n, line in enumerate(fh, 1):
                    if line.strip():
                        index.add(f"{origin}#{n}", json.loads(line), origin)
    return index


# ---------------------------------------------------------------------------
# The check
# ---------------------------------------------------------------------------

def check(candidates, index, exclusions=None):
    """[violation] for candidate rows that reuse anything Model A or Model B saw.

    Checks in cost order and reports the first key that fires, so the report says *why* a row was
    rejected rather than just that it was.
    """
    violations = []
    ex = exclusions or {}
    # Model C's own locked test counts too. Its 68 repositories -- the 17 real-demo servers and the
    # repositories behind run7gpu's REVIEW scans -- belong to neither A's nor B's data, so nothing
    # else in the index would bar them, and a row from one of them in training is a plain train/test
    # leak in C's own evaluation.
    bad_repos = {normalise_repo(r) for r in (ex.get("a_repos", []) + ex.get("b_repos", [])
                                             + ex.get("c_locked_test_repos", []))}
    bad_repos.discard(None)
    bad_commits = {c.lower() for c in ex.get("c_locked_test_commits", []) if isinstance(c, str)}
    bad_ghsa = set(ex.get("b_ghsa", []))

    for i, row in enumerate(candidates):
        rid = row.get("id", f"candidate#{i}")

        repo = row_repo(row)
        if repo and (repo in index.repos or repo in bad_repos):
            where = index.repos.get(repo, ("exclusions.json", "exclusions.json"))[1]
            violations.append((rid, "repo", repo, where))
            continue

        ghsa = row.get("ghsa")
        if ghsa and ghsa in bad_ghsa:
            violations.append((rid, "ghsa", ghsa, "model-b-v8-data"))
            continue

        commit = row_commit(row)
        if commit and commit in index.commits:
            violations.append((rid, "commit", commit[:12], index.commits[commit][1]))
            continue
        if commit and commit in bad_commits:
            violations.append((rid, "commit", commit[:12], "model-c locked test"))
            continue

        text = row_text(row)
        if text is None:
            continue

        h = content_hash(text)
        if h in index.hashes:
            violations.append((rid, "content_hash", h[:12], index.hashes[h][1]))
            continue

        match, j = index.near_duplicate(text)
        if match:
            violations.append((rid, "jaccard", f"{j:.3f}", match))

    return violations


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reference", nargs="+", required=True,
                    help="Model A and Model B dataset directories")
    ap.add_argument("--candidates", required=True, help="Model C candidate rows (.jsonl)")
    ap.add_argument("--exclusions", default=str(Path(__file__).resolve().parent / "exclusions.json"))
    ap.add_argument("--report", default=None)
    a = ap.parse_args()

    ex = {}
    p = Path(a.exclusions)
    if p.exists():
        ex = json.loads(p.read_text(encoding="utf-8"))
        declared = ex.get("declared_sources") or {}
        if not declared.get("verified", True):
            print("WARNING: exclusions.json declared_sources.verified is false --", declared.get("why"),
                  file=sys.stderr)

    print(f"indexing reference corpora: {', '.join(Path(d).name for d in a.reference)} ...",
          file=sys.stderr)
    index = load_reference(a.reference)
    print(f"  {index.n} reference rows | {len(index.repos)} repos | {len(index.commits)} commits | "
          f"{len(index.hashes)} content hashes | {len(index.buckets)} LSH buckets", file=sys.stderr)

    cands = [json.loads(l) for l in Path(a.candidates).read_text(encoding="utf-8").splitlines() if l.strip()]
    violations = check(cands, index, ex)

    lines = [f"# Overlap check", "",
             f"- candidates: `{a.candidates}` ({len(cands)} rows)",
             f"- reference: {', '.join('`' + Path(d).name + '`' for d in a.reference)} ({index.n} rows)",
             f"- keys: repo, commit SHA, normalised-content sha256, word {NGRAM}-gram Jaccard >= {JACCARD_THRESHOLD}",
             f"- MinHash {NUM_PERM} permutations, {BANDS} bands x {ROWS} rows", ""]
    if violations:
        lines += [f"## FAIL — {len(violations)} overlapping row(s)", "",
                  "| candidate | key | value | matched in |", "|---|---|---|---|"]
        lines += [f"| `{r}` | {k} | `{v}` | `{w}` |" for r, k, v, w in violations[:200]]
        if len(violations) > 200:
            lines.append(f"| … | | | {len(violations) - 200} more |")
    else:
        lines.append("## PASS — no row reuses anything Model A or Model B saw")
    report = "\n".join(lines) + "\n"

    if a.report:
        Path(a.report).write_text(report, encoding="utf-8")
        print(f"report -> {a.report}", file=sys.stderr)
    print(report)

    if violations:
        sys.exit(f"overlap check FAILED: {len(violations)} row(s). The dataset is not independent "
                 f"of Models A and B; fix the sources rather than dropping the rows silently.")


if __name__ == "__main__":
    main()
