"""Tests for the offline parts of the GHSA harvest.

The network parts are not mocked -- what matters here is the diff arithmetic, because an off-by-one
in the line numbers silently extracts the *wrong function* from an otherwise correct commit, and the
row still looks fine.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import harvest_ghsa as hg


PATCH = """@@ -10,7 +10,8 @@ def other(self):
 def run(cmd):
-    return os.system(cmd)
+    import shlex
+    return subprocess.run(shlex.split(cmd), check=True)

 def tail(x):
"""


class TestChangedLines(unittest.TestCase):
    def test_single_hunk(self):
        old, new = hg.changed_lines(PATCH)
        # Hunk starts at old line 10 / new line 10. Line 10 is context (`def run`), so the removal
        # is old line 11 and the two additions are new lines 11 and 12.
        self.assertEqual(old, {11})
        self.assertEqual(new, {11, 12})

    def test_two_hunks_each_reset_the_counters(self):
        patch = ("@@ -1,3 +1,3 @@\n a\n-b\n+B\n"
                 "@@ -50,3 +60,3 @@\n x\n-y\n+Y\n")
        old, new = hg.changed_lines(patch)
        self.assertEqual(old, {2, 51})
        self.assertEqual(new, {2, 61})

    def test_hunk_header_without_a_length(self):
        # `@@ -7 +7 @@` is legal when the hunk is one line long.
        old, new = hg.changed_lines("@@ -7 +7 @@\n-a\n+b\n")
        self.assertEqual((old, new), ({7}, {7}))

    def test_no_newline_marker_is_not_a_line(self):
        patch = "@@ -1,2 +1,2 @@\n-a\n\\ No newline at end of file\n+b\n c\n"
        old, new = hg.changed_lines(patch)
        self.assertEqual(old, {1})
        self.assertEqual(new, {1})
        # `c` is context and must land on line 2 of both sides, not 3.
        self.assertNotIn(3, old | new)

    def test_blank_context_line_still_advances(self):
        patch = "@@ -1,4 +1,4 @@\n a\n\n b\n-c\n+C\n"
        old, _ = hg.changed_lines(patch)
        self.assertEqual(old, {4})

    def test_pure_addition_has_no_old_lines(self):
        old, new = hg.changed_lines("@@ -5,2 +5,3 @@\n a\n+b\n c\n")
        self.assertEqual(old, set())
        self.assertEqual(new, {6})

    def test_empty_patch(self):
        self.assertEqual(hg.changed_lines(""), (set(), set()))
        self.assertEqual(hg.changed_lines(None), (set(), set()))


class TestCommitRefs(unittest.TestCase):
    def adv(self, *refs):
        return {"references": list(refs)}

    def test_commit_url(self):
        c, p = hg.commit_refs(self.adv(
            "https://github.com/acme/widget/commit/0123456789abcdef0123456789abcdef01234567"))
        self.assertEqual(c, [("acme", "widget", "0123456789abcdef0123456789abcdef01234567")])
        self.assertEqual(p, [])

    def test_commits_plural_and_short_sha(self):
        c, _ = hg.commit_refs(self.adv("https://github.com/a/b/commits/abc1234"))
        self.assertEqual(c, [("a", "b", "abc1234")])

    def test_pull_request_url(self):
        c, p = hg.commit_refs(self.adv("https://github.com/acme/widget/pull/42"))
        self.assertEqual(c, [])
        self.assertEqual(p, [("acme", "widget", "42")])

    def test_dot_git_suffix_is_dropped(self):
        # Otherwise `acme/widget.git` and `acme/widget` are two different repos to the exclusion
        # check, and a repo Model B trained on slips through under its other spelling.
        c, _ = hg.commit_refs(self.adv("https://github.com/acme/widget.git/commit/abcdef1"))
        self.assertEqual(c[0][1], "widget")

    def test_unrelated_reference_is_ignored(self):
        c, p = hg.commit_refs(self.adv("https://nvd.nist.gov/vuln/detail/CVE-2026-1",
                                       "https://example.com/advisory"))
        self.assertEqual((c, p), ([], []))

    def test_missing_references_key(self):
        self.assertEqual(hg.commit_refs({}), ([], []))


class TestExclusions(unittest.TestCase):
    def test_keys_are_case_folded(self):
        import json
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.json"
            p.write_text(json.dumps({"a_repos": ["ACME/Widget"], "b_repos": ["other/Thing"],
                                     "b_ghsa": ["ghsa-aaaa-bbbb-cccc"],
                                     "b_commits": ["ABCDEF1"]}), encoding="utf-8")
            e = hg.load_exclusions(p)
        # The harvest lowercases slugs and uppercases advisory ids before comparing; if the index
        # kept its original case these sets would never match anything.
        self.assertIn("acme/widget", e["repos"])
        self.assertIn("other/thing", e["repos"])
        self.assertIn("GHSA-AAAA-BBBB-CCCC", e["ghsa"])
        self.assertIn("abcdef1", e["commits"])


class TestAuthFailuresAreNotCached(unittest.TestCase):
    """A run before `gh auth login` must not leave a cache full of nulls.

    Found by running the tools stage unauthenticated: every request was refused and written to the
    cache as `null`, so an authenticated re-run would have read those back and reported an empty
    harvest with no error at all.
    """

    def test_auth_fragments_are_recognised(self):
        from harvest_ghsa import Api
        for message in ("You are not logged into any GitHub hosts.",
                        "gh: Bad credentials (HTTP 401)",
                        "This endpoint requires authentication",
                        "To log in, run: gh auth login"):
            self.assertTrue(any(f in message.lower() for f in Api.AUTH_ERRORS), message)

    def test_a_missing_resource_is_not_mistaken_for_an_auth_failure(self):
        from harvest_ghsa import Api
        for message in ("gh: Not Found (HTTP 404)", "gh: Gone (HTTP 410)",
                        "gh: Unavailable For Legal Reasons (HTTP 451)"):
            self.assertFalse(any(f in message.lower() for f in Api.AUTH_ERRORS), message)

    def test_a_403_rate_limit_message_is_not_read_as_an_auth_failure(self):
        from harvest_ghsa import Api
        message = "API rate limit exceeded for user ID 1 (HTTP 403)"
        self.assertFalse(any(f in message.lower() for f in Api.AUTH_ERRORS))

    def test_a_network_failure_is_recognised_as_transient(self):
        # These must never be cached. `null` in the cache is indistinguishable from "GitHub says
        # this does not exist", so one dropped connection would become one permanently missing row
        # with nothing to show it ever existed -- and it happens exactly when least visible, such
        # as closing a laptop lid mid-run.
        from harvest_ghsa import Api
        for message in ("dial tcp: lookup api.github.com: no such host",
                        "Get \"https://api.github.com/x\": net/http: TLS handshake timeout",
                        "read tcp 10.0.0.1:443: connection reset by peer",
                        "connection refused",
                        "503 Service Unavailable"):
            self.assertTrue(any(f in message.lower() for f in Api.TRANSIENT_ERRORS), message)

    def test_a_missing_resource_is_not_transient(self):
        # A 404 must still be cached, or every deleted repository is retried on every run forever.
        from harvest_ghsa import Api
        for message in ("gh: Not Found (HTTP 404)", "gh: Gone (HTTP 410)"):
            self.assertFalse(any(f in message.lower() for f in Api.TRANSIENT_ERRORS), message)


class TestThreatMapping(unittest.TestCase):
    def test_every_mapped_threat_exists_in_the_contract(self):
        import json
        contracts = Path(__file__).resolve().parents[3] / "contracts" / "threats.json"
        known = set(json.loads(contracts.read_text(encoding="utf-8"))["threats"])
        self.assertTrue(set(hg.CWE_THREAT.values()) <= known,
                        set(hg.CWE_THREAT.values()) - known)

    def test_both_command_injection_cwes_map_together(self):
        self.assertEqual(hg.CWE_THREAT["CWE-77"], hg.CWE_THREAT["CWE-78"])

    def test_the_brief_s_seven_cwes_are_all_covered(self):
        self.assertEqual(sorted(hg.CWE_THREAT),
                         ["CWE-22", "CWE-502", "CWE-77", "CWE-78", "CWE-89", "CWE-918", "CWE-94"])


if __name__ == "__main__":
    unittest.main()


class TestLicencePolicy(unittest.TestCase):
    """The licence allow-list, which decides what may be redistributed in the dataset."""

    def test_the_two_harvests_agree(self):
        # Two copies of a licence policy is one copy too many; if they drift, one harvest keeps
        # rows the other would have dropped and Form 13 stops describing the dataset.
        import harvest_ghsa
        import harvest_text
        self.assertEqual(harvest_ghsa.OK_LICENCES, harvest_text.OK_LICENCES)

    def test_licences_more_permissive_than_mit_are_not_excluded(self):
        # The incoherence this list had: CC0-1.0 is a public-domain dedication and BlueOak-1.0.0 is
        # an OSI-approved permissive licence, and both were being dropped while MIT was kept.
        from harvest_ghsa import OK_LICENCES
        for spdx in ("CC0-1.0", "BlueOak-1.0.0", "Unlicense", "0BSD", "MIT"):
            self.assertIn(spdx, OK_LICENCES, spdx)

    def test_no_licence_is_not_a_permissive_licence(self):
        from harvest_ghsa import OK_LICENCES
        # 20% of the advisory repositories reported NOASSERTION. Absence of terms is not consent.
        self.assertNotIn("NOASSERTION", OK_LICENCES)
        self.assertNotIn("", OK_LICENCES)

    def test_copyleft_stays_out(self):
        from harvest_ghsa import OK_LICENCES
        for spdx in ("GPL-2.0", "GPL-3.0", "AGPL-3.0", "LGPL-2.1", "LGPL-3.0", "EPL-2.0"):
            self.assertNotIn(spdx, OK_LICENCES, spdx)
