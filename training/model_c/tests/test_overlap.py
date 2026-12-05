"""Tests for the four-key overlap check.

  cd training/model_c && python -m unittest discover -s tests

Each key is exercised in isolation. That matters more than it sounds: the check tries the keys in
cost order and stops at the first hit, so a fixture that still carries its repo name is caught by
key 1 and proves nothing about keys 3 and 4. The first run of the big-corpus smoke test did exactly
that -- 22 rows flagged, but the Jaccard path was never reached.
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import overlap  # noqa: E402

BASE = ("def transfer_funds(source_account, target_account, amount, currency, reference_note):\n"
        "    ledger = open_ledger(source_account)\n"
        "    if ledger.balance < amount:\n"
        "        raise InsufficientFunds(source_account, amount, currency)\n"
        "    ledger.debit(amount, currency, reference_note)\n"
        "    credit_target(target_account, amount, currency, reference_note)\n"
        "    return {'status': 'done', 'reference': reference_note}\n")

# A longer body, because the 5-gram Jaccard behaves completely differently at the two lengths.
LONG = "\n".join(
    [f"def build_invoice_{n}(order, customer, tax_table, discount_policy, audit_log):"
     f"\n    subtotal = sum(line_total(item, tax_table) for item in order.items)"
     f"\n    discount = discount_policy.apply(customer, subtotal, order.placed_at)"
     f"\n    audit_log.record('invoice', customer.id, subtotal, discount, order.id)"
     f"\n    return Invoice(customer, subtotal - discount, tax_table.rate_for(customer.region))"
     for n in range(12)])


def index_with(*rows):
    idx = overlap.ReferenceIndex()
    for i, r in enumerate(rows):
        idx.add(f"ref#{i}", r, "ref")
    return idx


class TestRepoNormalisation(unittest.TestCase):
    def test_forms_collapse_to_owner_name(self):
        for value in ("https://github.com/Owner/Name.git", "git@github.com:Owner/Name.git",
                      "repo:Owner/Name", "Owner/Name", "https://github.com/Owner/Name"):
            self.assertEqual(overlap.normalise_repo(value), "owner/name", value)

    def test_blob_url_reduces_to_the_repo(self):
        url = "https://github.com/Cyanheads/Git-MCP-Server/blob/" + "f" * 40 + "/src/x.ts"
        self.assertEqual(overlap.normalise_repo(url), "cyanheads/git-mcp-server")

    def test_junk_is_none(self):
        for value in (None, "", "   ", "notarepo", 42):
            self.assertIsNone(overlap.normalise_repo(value))


class TestCommitExtraction(unittest.TestCase):
    def test_explicit_field(self):
        self.assertEqual(overlap.row_commit({"commit": "A" * 40}), "a" * 40)

    def test_recovered_from_a_blob_url(self):
        sha = "0123456789abcdef0123456789abcdef01234567"
        self.assertEqual(overlap.row_commit({"provenance_url": f"https://github.com/o/n/blob/{sha}/f.py"}), sha)

    def test_short_or_non_hex_is_not_a_commit(self):
        self.assertIsNone(overlap.row_commit({"commit": "abc123"}))
        self.assertIsNone(overlap.row_commit({"commit": "z" * 40}))


class TestEachKeyInIsolation(unittest.TestCase):
    """Every fixture strips the keys cheaper than the one under test, so a hit can only have come
    from that key."""

    def test_key1_repo(self):
        idx = index_with({"repo": "acme/widget", "code": "irrelevant text here"})
        v = overlap.check([{"id": "c", "repo": "https://github.com/ACME/Widget.git",
                            "code": "totally different content"}], idx)
        self.assertEqual([(x[0], x[1]) for x in v], [("c", "repo")])

    def test_key2_commit(self):
        sha = "a" * 40
        idx = index_with({"repo": "acme/widget", "commit": sha, "code": "some code"})
        v = overlap.check([{"id": "c", "commit": sha, "code": "entirely unrelated body"}], idx)
        self.assertEqual([(x[0], x[1]) for x in v], [("c", "commit")])

    def test_key3_content_hash_catches_a_pure_reformat(self):
        idx = index_with({"repo": "acme/widget", "code": BASE})
        reformatted = BASE.replace("\n", "\n\n").replace("    ", "        ") + "   "
        v = overlap.check([{"id": "c", "code": reformatted}], idx)
        self.assertEqual([(x[0], x[1]) for x in v], [("c", "content_hash")])

    def test_key4_jaccard_catches_a_near_duplicate(self):
        """One edit in a long body: the hash differs, nearly all the 5-grams do not.

        LONG, not BASE. See TestJaccardSensitivity for why that distinction is the whole story."""
        idx = index_with({"repo": "acme/widget", "code": LONG})
        near = LONG.replace("line_total", "row_total")
        self.assertNotEqual(overlap.content_hash(near), overlap.content_hash(LONG))
        v = overlap.check([{"id": "c", "code": near}], idx)
        self.assertEqual([(x[0], x[1]) for x in v], [("c", "jaccard")])
        self.assertGreaterEqual(float(v[0][2]), overlap.JACCARD_THRESHOLD)

    def test_genuinely_different_code_passes(self):
        idx = index_with({"repo": "acme/widget", "code": BASE})
        other = ("def render_invoice(order_id, template_name):\n"
                 "    template = load_template(template_name)\n"
                 "    return template.render(fetch_order(order_id))\n")
        self.assertEqual(overlap.check([{"id": "c", "code": other}], idx), [])

    def test_ghsa_from_the_exclusion_list(self):
        idx = index_with({"repo": "acme/widget", "code": BASE})
        v = overlap.check([{"id": "c", "ghsa": "GHSA-xxxx-yyyy-zzzz", "code": "new code"}],
                          idx, {"b_ghsa": ["GHSA-xxxx-yyyy-zzzz"]})
        self.assertEqual([(x[0], x[1]) for x in v], [("c", "ghsa")])

    def test_repo_from_exclusions_without_an_indexed_row(self):
        """exclusions.json carries repos whose rows are not loaded; they must still bar a candidate."""
        idx = index_with({"repo": "other/thing", "code": "x y z"})
        v = overlap.check([{"id": "c", "repo": "acme/widget", "code": "fresh"}],
                          idx, {"b_repos": ["acme/widget"], "a_repos": []})
        self.assertEqual([(x[0], x[1]) for x in v], [("c", "repo")])


class TestJaccardBoundary(unittest.TestCase):
    def test_identical_sets(self):
        s = overlap.shingles(BASE)
        self.assertEqual(overlap.jaccard(s, s), 1.0)

    def test_disjoint_sets(self):
        self.assertEqual(overlap.jaccard({1, 2}, {3, 4}), 0.0)

    def test_short_text_still_produces_a_shingle(self):
        """Under 5 words would otherwise yield an empty set and match nothing -- the failure mode
        that would quietly exempt every short tool description from the check."""
        self.assertTrue(overlap.shingles("read a file"))
        self.assertTrue(overlap.shingles("ls"))

    def test_empty_text_has_no_shingles(self):
        self.assertEqual(overlap.shingles("   "), set())

    def test_a_small_edit_to_a_long_body_stays_above_threshold(self):
        a = overlap.shingles(LONG)
        b = overlap.shingles(LONG.replace("line_total", "row_total"))
        self.assertGreaterEqual(overlap.jaccard(a, b), overlap.JACCARD_THRESHOLD)

    def test_a_rewrite_falls_below_threshold(self):
        other = "def render_invoice(order_id, template_name): return load_template(template_name)"
        self.assertLess(overlap.jaccard(overlap.shingles(BASE), overlap.shingles(other)),
                        overlap.JACCARD_THRESHOLD)


class TestJaccardSensitivity(unittest.TestCase):
    """What key 4 does and does not catch — measured, not assumed.

    A word 5-gram Jaccard is far more sensitive on short text than it looks. BASE is 7 lines and
    yields only 30 shingles, so a single identifier occurring four times sits in ~20 of them and
    renaming it drops the score to 0.22. At >= 0.80 the key therefore catches near-identical text,
    not renamed near-duplicates. That is not a defect to tune away — 0.80 is the threshold the brief
    fixes, and Model A's own build removed just 13 rows out of 17,509 with it — but it is the
    reason keys 1-3 and the 792-repo exclusion carry the real weight, and DATASET_REPORT.md must
    say so rather than implying key 4 is a semantic duplicate detector.
    """

    def test_short_body_renaming_falls_below_threshold(self):
        for replacement in (("currency", "ccy"), ("ledger", "book"), ("amount", "value")):
            j = overlap.jaccard(overlap.shingles(BASE),
                                overlap.shingles(BASE.replace(*replacement)))
            self.assertLess(j, overlap.JACCARD_THRESHOLD, replacement)

    def test_long_body_renaming_stays_above_threshold(self):
        j = overlap.jaccard(overlap.shingles(LONG), overlap.shingles(LONG.replace("audit_log", "trail")))
        self.assertGreaterEqual(j, overlap.JACCARD_THRESHOLD)

    def test_reformatting_is_caught_by_key_3_not_key_4(self):
        """Whitespace changes leave the shingles identical, so content_hash already had it."""
        reformatted = BASE.replace("\n", "\n\n")
        self.assertEqual(overlap.jaccard(overlap.shingles(BASE), overlap.shingles(reformatted)), 1.0)
        self.assertEqual(overlap.content_hash(BASE), overlap.content_hash(reformatted))

    def test_the_same_edit_costs_less_in_a_longer_body(self):
        """The property the whole class is about: an identical rename is survivable in a long body
        and fatal in a short one, so key 4's reach depends on evidence length, not on edit size."""
        short = overlap.jaccard(overlap.shingles(BASE), overlap.shingles(BASE.replace("amount", "value")))
        long_ = overlap.jaccard(overlap.shingles(LONG), overlap.shingles(LONG.replace("subtotal", "net")))
        self.assertLess(short, overlap.JACCARD_THRESHOLD)
        self.assertGreater(long_, short)

    def test_repeated_blocks_do_not_inflate_the_shingle_count(self):
        """Shingles are a set, so 12 near-identical blocks collapse: LONG holds ~94, not ~360.
        Worth pinning — it is why a file of boilerplate can near-duplicate another one cheaply."""
        self.assertGreater(len(overlap.shingles(LONG)), len(overlap.shingles(BASE)))
        self.assertLess(len(overlap.shingles(LONG)), 12 * len(overlap.shingles(BASE)))


class TestDeterminism(unittest.TestCase):
    """Python's hash() is salted per process. If anything here used it, the same corpus would give
    a different report on a different run and the check would not be evidence of anything."""

    def test_shingles_are_stable_across_calls(self):
        self.assertEqual(overlap.shingles(BASE), overlap.shingles(BASE))

    def test_content_hash_is_stable(self):
        self.assertEqual(overlap.content_hash(BASE), overlap.content_hash(BASE))

    def test_minhash_is_stable_for_the_same_permutations(self):
        idx = overlap.ReferenceIndex()
        s = overlap.shingles(BASE)
        self.assertTrue((overlap.minhash(s, idx.a, idx.b) == overlap.minhash(s, idx.a, idx.b)).all())

    def test_two_indexes_use_the_same_permutations(self):
        """Seeded, so a reference index built today and a candidate hashed tomorrow still compare."""
        a, b = overlap.ReferenceIndex(), overlap.ReferenceIndex()
        self.assertTrue((a.a == b.a).all() and (a.b == b.b).all())

    def test_same_candidates_same_violations(self):
        idx = index_with({"repo": "acme/widget", "code": BASE})
        c = [{"id": "c", "code": BASE}]
        self.assertEqual(overlap.check(c, idx), overlap.check(c, idx))


class TestTextRows(unittest.TestCase):
    """Model A's rows carry `text` and `group`, not `code` and `repo`."""

    def test_group_is_read_as_a_repo(self):
        idx = index_with({"group": "repo:cloudflare/mcp-server-cloudflare", "text": "a: does a thing"})
        v = overlap.check([{"id": "c", "repo": "cloudflare/mcp-server-cloudflare", "text": "b: other"}], idx)
        self.assertEqual([(x[0], x[1]) for x in v], [("c", "repo")])

    def test_non_repo_group_is_not_treated_as_a_repo(self):
        self.assertIsNone(overlap.normalise_repo("mcptox:BaiduMap"))

    def test_duplicate_description_is_caught_by_content_hash(self):
        desc = "fetch_url: Downloads the contents of a URL and returns it as text for the agent."
        idx = index_with({"group": "mcptox:X", "text": desc})
        v = overlap.check([{"id": "c", "text": desc}], idx)
        self.assertEqual([(x[0], x[1]) for x in v], [("c", "content_hash")])

    def test_row_with_no_text_or_code_is_skipped_not_crashed(self):
        idx = index_with({"repo": "acme/widget", "code": BASE})
        self.assertEqual(overlap.check([{"id": "c"}], idx), [])


if __name__ == "__main__":
    unittest.main()


class TestLockedTestIsExcluded(unittest.TestCase):
    """Model C's own locked test must not appear in its training data.

    The plan builds C's locked test from the 17 real-demo servers and run7gpu's REVIEW scans. Those
    repositories belong to neither Model A's nor Model B's data, so nothing else in the exclusion
    index would bar them -- a row from one of them in training is a plain train/test leak in C's own
    evaluation, and no other gate would notice.

    Found while checking whether the harvest had already picked any of them up. It had not, but the
    first check said so for the wrong reason: `real_demo.json` stores `repo` as a full URL while the
    harvest stores `owner/name`, and comparing the two spellings matches nothing, which looks
    exactly like "no overlap".
    """

    EXCL = {
        "a_repos": [], "b_repos": [], "b_ghsa": [],
        "c_locked_test_repos": ["burtthecoder/mcp-maigret", "aiondadotcom/mcp-ssh"],
        "c_locked_test_commits": ["f086de5eb7d95af73ff8ba0de9eb3e8827ed4e1b"],
    }

    def test_a_locked_test_repo_is_a_violation(self):
        rows = [{"id": "r1", "repo": "burtthecoder/mcp-maigret", "code": "def f():\n    pass\n"}]
        got = overlap.check(rows, overlap.ReferenceIndex(), self.EXCL)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0][1], "repo")

    def test_the_url_spelling_matches_the_slug_spelling(self):
        # The bug that made the first check meaningless.
        rows = [{"id": "r2", "provenance_url":
                 "https://github.com/BurtTheCoder/mcp-maigret/blob/main/src/index.ts",
                 "code": "def f():\n    pass\n"}]
        got = overlap.check(rows, overlap.ReferenceIndex(), self.EXCL)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0][1], "repo")

    def test_a_locked_test_commit_is_a_violation(self):
        rows = [{"id": "r3", "repo": "someone/else",
                 "commit": "F086DE5EB7D95AF73FF8BA0DE9EB3E8827ED4E1B",
                 "code": "def f():\n    pass\n"}]
        got = overlap.check(rows, overlap.ReferenceIndex(), self.EXCL)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0][1], "commit")
        self.assertIn("locked test", got[0][3])

    def test_an_unrelated_repo_still_passes(self):
        rows = [{"id": "r4", "repo": "nobody/unrelated", "code": "def g():\n    return 7\n"}]
        self.assertEqual(overlap.check(rows, overlap.ReferenceIndex(), self.EXCL), [])

    def test_the_real_index_carries_the_locked_test_keys(self):
        import json
        from pathlib import Path
        idx = json.loads((Path(__file__).resolve().parents[1] / "exclusions.json")
                         .read_text(encoding="utf-8"))
        self.assertGreaterEqual(len(idx.get("c_locked_test_repos", [])), 17)
        self.assertIn("burtthecoder/mcp-maigret", idx["c_locked_test_repos"])


class TestEvidenceWinsOverTheModelInput(unittest.TestCase):
    """Model C's rows carry both `evidence` and `text`, and the order matters.

    `evidence` is the handler or description; `text` is the full model input, with the
    `[THREAT] ... [KIND] ... [TOOL] ... [EVIDENCE]` header in front. Preferring `text` meant the
    content hash covered the header too, so a candidate could never hash equal to the same code
    sitting in Model A's or Model B's data. Keys 3 and 4 stopped matching for every code row the
    moment the `text` field was added -- and reported clean while doing it.
    """

    LEAKED = ("def already_seen(target_url, token):\n"
              "    headers = {'Authorization': 'Bearer ' + token}\n"
              "    return requests.get(target_url, headers=headers, timeout=30)\n")

    def index_with_leaked(self):
        idx = overlap.ReferenceIndex()
        idx.add("ref#1", {"repo": "someone/never-listed", "code": self.LEAKED}, "model-b/train")
        return idx

    def test_row_text_prefers_evidence(self):
        row = {"evidence": self.LEAKED, "text": "[THREAT] ssrf [KIND] code [TOOL] f [EVIDENCE] "
                                                + self.LEAKED}
        self.assertEqual(overlap.row_text(row), self.LEAKED)

    def test_the_content_hash_matches_the_same_code_in_the_reference(self):
        row = {"id": "c1", "repo": "brand/new", "evidence": self.LEAKED,
               "text": "[THREAT] ssrf [KIND] code [TOOL] f(params: u) [EVIDENCE] " + self.LEAKED}
        got = overlap.check([row], self.index_with_leaked(), {})
        self.assertEqual(len(got), 1, got)
        self.assertEqual(got[0][1], "content_hash")

    def test_the_header_alone_would_have_hidden_it(self):
        # Same row without `evidence`: only the prefixed input is available, and it no longer
        # hashes equal. This is the behaviour the ordering fix removes.
        row = {"id": "c2", "repo": "brand/new",
               "text": "[THREAT] ssrf [KIND] code [TOOL] f(params: u) [EVIDENCE] " + self.LEAKED}
        self.assertEqual(overlap.check([row], self.index_with_leaked(), {}), [])

    def test_a_model_a_row_still_resolves_to_its_own_text_field(self):
        row = {"group": "repo:acme/widget", "text": "Read a file from disk."}
        self.assertEqual(overlap.row_text(row), "Read a file from disk.")
