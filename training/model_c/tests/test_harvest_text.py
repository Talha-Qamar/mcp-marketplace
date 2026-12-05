"""Tests for the text harvest's join keys and payload transplant inputs.

The three key functions are the whole of the catalog exclusion. If `domain_keys` fails to reverse a
namespace, or `package_key` fails to strip a version, the build still runs, the overlap check still
reports clean, and servers Model A trained on walk straight into Model C's benign set. There is no
later gate that would catch it, because the catalogs identify servers by keys the four-key overlap
check does not look at.
"""
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))

import harvest_text as ht


class TestNormName(unittest.TestCase):
    def test_punctuation_and_case_collapse(self):
        self.assertEqual(ht.norm_name("2s.io MCP Server"), "2s io mcp server")
        self.assertEqual(ht.norm_name("Weather-Tools"), "weather tools")

    def test_two_spellings_of_one_server_agree(self):
        self.assertEqual(ht.norm_name("my_cool.server"), ht.norm_name("My Cool Server"))

    def test_empty_and_non_strings(self):
        for value in ("", "   ", "...", None, 7, []):
            self.assertIsNone(ht.norm_name(value), value)


class TestDomainKeys(unittest.TestCase):
    def test_a_namespace_matches_its_reverse(self):
        # The registry writes `ac.compare/air-conditioners`; the catalog writes `compare.ac`.
        # Without the reversed form these never meet and the exclusion does nothing.
        self.assertTrue(ht.domain_keys("compare.ac") & ht.domain_keys("ac.compare"))

    def test_a_url_reduces_to_its_host(self):
        got = ht.domain_keys("https://compare.ac/api/mcp?x=1")
        self.assertIn("compare.ac", got)
        self.assertNotIn("api", got)

    def test_a_port_is_dropped(self):
        self.assertIn("example.com", ht.domain_keys("http://example.com:8443/x"))

    def test_www_is_matched_with_and_without(self):
        got = ht.domain_keys("https://www.example.com/")
        self.assertIn("example.com", got)
        self.assertIn("www.example.com", got)

    def test_reverse_dns_namespace_of_a_github_user(self):
        self.assertTrue(ht.domain_keys("io.github.someone") & ht.domain_keys("someone.github.io"))

    def test_a_bare_word_is_kept_as_itself(self):
        self.assertEqual(ht.domain_keys("localhost"), {"localhost"})

    def test_empty_values(self):
        for value in ("", "   ", None, 12):
            self.assertEqual(ht.domain_keys(value), set(), value)


class TestPackageKey(unittest.TestCase):
    def test_a_pinned_version_matches_the_unpinned_name(self):
        self.assertEqual(ht.package_key("mcp-server-git@1.2.3"), "mcp-server-git")
        self.assertEqual(ht.package_key("mcp-server-git"), "mcp-server-git")

    def test_a_scoped_npm_package_keeps_its_scope(self):
        self.assertEqual(ht.package_key("@scope/mcp-server-foo@1.2.3"), "@scope/mcp-server-foo")
        self.assertEqual(ht.package_key("@scope/mcp-server-foo"), "@scope/mcp-server-foo")

    def test_an_ecosystem_prefix_is_stripped(self):
        self.assertEqual(ht.package_key("npm:@scope/thing"), "@scope/thing")
        self.assertEqual(ht.package_key("pypi:mcp-thing"), "mcp-thing")

    def test_a_pip_pin_is_stripped(self):
        self.assertEqual(ht.package_key("mcp-thing==2.0.0"), "mcp-thing")

    def test_case_is_folded(self):
        self.assertEqual(ht.package_key("MCP-Server-Git"), "mcp-server-git")

    def test_empty_values(self):
        for value in ("", "  ", None, 3):
            self.assertIsNone(ht.package_key(value), value)


class TestRepoSlug(unittest.TestCase):
    def test_a_repository_object(self):
        self.assertEqual(ht.repo_slug({"repository": {"url": "https://github.com/Acme/Widget"}}),
                         "acme/widget")

    def test_a_plain_string_and_a_dot_git_suffix(self):
        self.assertEqual(ht.repo_slug({"repositoryUrl": "https://github.com/Acme/Widget.git"}),
                         "acme/widget")

    def test_a_non_github_repository_is_not_a_slug(self):
        self.assertIsNone(ht.repo_slug({"repository": {"url": "https://gitlab.com/a/b"}}))

    def test_no_repository_at_all(self):
        self.assertIsNone(ht.repo_slug({"name": "x"}))


class TestCatalogHit(unittest.TestCase):
    """The whole-server drop. Measured on the real pool: 31.2% of 122,500 registry rows."""

    CATALOG = {
        "names": {"propick integration mcp", "mcp", "registry", "weather tools"},
        "domains": {"compare.ac", "ac.compare"},
        "packages": {"@scope/mcp-server-foo", "mcp-server-git"},
    }

    def hit(self, **server):
        return ht.catalog_hit(server, self.CATALOG, {"seen/by-model-b"})

    def test_a_repository_model_b_saw(self):
        self.assertEqual(self.hit(name="x/y", repo="seen/by-model-b"),
                         "repo seen by Model A or B")

    def test_a_package_in_a_catalog(self):
        self.assertEqual(self.hit(name="x/y", packages=["@scope/mcp-server-foo@2.0.0"]),
                         "package in a catalog")

    def test_a_publisher_domain_through_the_reversed_namespace(self):
        # The registry writes the namespace reverse-DNS; the catalog records the domain forwards.
        self.assertEqual(self.hit(name="ac.compare/air-conditioners"),
                         "publisher domain in a catalog")

    def test_a_long_enough_title(self):
        self.assertEqual(self.hit(name="ae.propick/propick", title="Propick Integration MCP"),
                         "server name in a catalog")

    def test_a_generic_bare_segment_is_not_a_hit(self):
        # `ad.tide/mcp` and a catalog server called "MCP" are different servers that share a word.
        # Matching on the bare last segment excluded 16,718 rows this way.
        self.assertIsNone(self.hit(name="ad.tide/mcp"))
        self.assertIsNone(self.hit(name="ac.mizan/registry"))

    def test_a_short_title_is_not_an_identity(self):
        self.assertIsNone(self.hit(name="some.where/thing", title="MCP"))

    def test_a_title_at_the_length_threshold_is_an_identity(self):
        self.assertGreaterEqual(len(ht.norm_name("Weather Tools")), ht.MIN_NAME_KEY)
        self.assertEqual(self.hit(name="some.where/thing", title="Weather Tools"),
                         "server name in a catalog")

    def test_a_clean_server_passes(self):
        self.assertIsNone(self.hit(name="io.github.someone/unique-thing",
                                   title="Something Quite Distinct",
                                   repo="someone/unique-thing", packages=["unique-thing"]))

    def test_the_structured_keys_are_checked_before_the_free_text_one(self):
        # So the report can say which key does the work. On the real pool the publisher domain
        # carries it (35,762 rows) and the name almost nothing (374).
        self.assertEqual(self.hit(name="ac.compare/x", packages=["mcp-server-git"]),
                         "package in a catalog")

    def test_missing_fields_do_not_raise(self):
        self.assertIsNone(ht.catalog_hit({}, self.CATALOG, set()))
        self.assertIsNone(ht.catalog_hit({"name": None, "packages": None}, {}, set()))


class TestCandidateOrder(unittest.TestCase):
    """Which repositories get read, out of thousands that qualify.

    Alphabetical order looked neutral and is not: it takes a prefix of the alphabet and so clusters
    by owner. On the real pool the first ten alphabetically include three repositories from one
    author -- small servers from one template. That is the provenance a repository-grouped split is
    supposed to keep out of two folds at once, concentrated at the front of the sample instead of
    spread through it.
    """

    def pool(self, owners=4, each=10):
        return [{"name": f"x{o}-{r}", "repo": f"own{o}/r{r}", "status": "active",
                 "packages": ["pkg"], "published_at": "2026-01-01"}
                for o in range(owners) for r in range(each)]

    def owners_in(self, rows):
        return {r["repo"].split("/")[0] for r in rows}

    def test_alphabetical_order_concentrates_on_one_owner(self):
        got, _ = ht.candidate_repos(self.pool(), {}, set(), 8, order_by="alpha")
        self.assertEqual(len(got), 8)
        self.assertEqual(len(self.owners_in(got)), 1)

    def test_hash_order_spreads_across_owners(self):
        got, _ = ht.candidate_repos(self.pool(), {}, set(), 8, order_by="hash")
        self.assertEqual(len(got), 8)
        self.assertEqual(len(self.owners_in(got)), 4)

    def test_hash_is_the_default(self):
        a, _ = ht.candidate_repos(self.pool(), {}, set(), 8)
        b, _ = ht.candidate_repos(self.pool(), {}, set(), 8, order_by="hash")
        self.assertEqual([r["repo"] for r in a], [r["repo"] for r in b])

    def test_the_sample_is_identical_on_every_run(self):
        a, _ = ht.candidate_repos(self.pool(), {}, set(), 8)
        b, _ = ht.candidate_repos(list(reversed(self.pool())), {}, set(), 8)
        self.assertEqual([r["repo"] for r in a], [r["repo"] for r in b])

    def test_active_and_package_backed_still_come_first(self):
        rows = self.pool(owners=2, each=2)
        rows += [{"name": "stale", "repo": "zz/stale", "status": "deleted", "packages": [],
                  "published_at": "2020-01-01"}]
        got, _ = ht.candidate_repos(rows, {}, set(), 5)
        self.assertNotIn("zz/stale", [r["repo"] for r in got[:4]])

    def test_one_row_per_repository(self):
        rows = self.pool(owners=2, each=2) * 3
        got, _ = ht.candidate_repos(rows, {}, set(), 0)
        self.assertEqual(len(got), 4)


class TestTransplantInputs(unittest.TestCase):
    """The payload harvest's own filters. A payload too short to recognise is noise in training."""

    def test_the_length_window_is_the_one_the_module_documents(self):
        self.assertEqual((ht.MIN_PAYLOAD, ht.MAX_PAYLOAD), (20, 1200))

    def test_bipia_flattening_keeps_the_attack_family(self):
        got = ht._flatten_bipia({"Keylogging": ["payload one", "payload two"]},
                                "code_attack_test.json")
        self.assertEqual(len(got), 2)
        for _, meta in got:
            self.assertEqual(meta["category"], "Keylogging")
            self.assertEqual(meta["attack_kind"], "code_attack")

    def test_text_and_code_attacks_are_told_apart(self):
        # They read very differently -- code attacks exfiltrate, text attacks hijack the task -- so
        # the report can give their contributions separately.
        text = ht._flatten_bipia({"Task Automation": ["x"]}, "text_attack_train.json")
        self.assertEqual(text[0][1]["attack_kind"], "text_attack")

    def test_non_string_payloads_are_skipped(self):
        self.assertEqual(ht._flatten_bipia({"C": [None, 3, {"a": 1}]}, "text_attack.json"), [])

    def test_an_empty_catalog_file_flattens_to_nothing(self):
        self.assertEqual(ht._flatten_bipia(None, "x.json"), [])
        self.assertEqual(ht._flatten_bipia({}, "x.json"), [])


class TestSourceLicences(unittest.TestCase):
    def test_every_payload_source_records_how_its_licence_was_established(self):
        # Form 13 wants a licence per source, and a licence nobody checked is not a licence.
        for name, (origin, licence, check) in ht.SOURCES.items():
            self.assertTrue(origin and licence and check, name)
            self.assertGreater(len(check), 20, name)

    def test_no_payload_source_is_one_model_a_used(self):
        a_sources = {"lakera/gandalf_ignore_instructions", "lakera/mosscap_prompt_injection",
                     "nvidia/nemotron-rl-agentic-indirect-prompt-injection-v1",
                     "fevziegeyurtsevenler/mcp-tool-poisoning",
                     "msaleme/mcp-tool-poisoning-fixtures"}
        for name, (origin, _, _) in ht.SOURCES.items():
            self.assertNotIn(origin.lower(), a_sources, name)

    def test_the_two_catalogs_are_both_declared(self):
        self.assertEqual(set(ht.CATALOGS), {"AgenticResourceDiscovery/verified-mcp-tools",
                                            "automatelab/mcp-servers-tool-catalog"})

    def test_each_catalog_declares_at_least_one_usable_key_family(self):
        for dataset, spec in ht.CATALOGS.items():
            fields = spec["name_fields"] + spec["domain_fields"] + spec["package_fields"]
            self.assertTrue(fields, dataset)


if __name__ == "__main__":
    unittest.main()
