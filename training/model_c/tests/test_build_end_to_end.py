"""End-to-end runs of build_c_dataset.py as a subprocess.

The unit tests cover the split and balance functions. These cover the thing that actually protects
the project: that the gates fire in `main()` and stop the build, rather than existing as functions
nobody calls on the real path.
"""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
SCRIPT = HERE / "build_c_dataset.py"

GOOD_FUNC = """def fetch_report(report_id, base_url):
    target = base_url + "/reports/" + str(report_id)
    response = requests.get(target, timeout=30)
    response.raise_for_status()
    return response.json()
"""
FIXED_FUNC = """def fetch_report(report_id, base_url):
    if not base_url.startswith(ALLOWED_PREFIX):
        raise ValueError("refusing a base url outside the allow list")
    target = base_url + "/reports/" + str(report_id)
    response = requests.get(target, timeout=30)
    response.raise_for_status()
    return response.json()
"""


def pair(repo, ghsa, commit, threat="ssrf", pre=GOOD_FUNC, post=FIXED_FUNC):
    base = {"ghsa": ghsa, "cve": None, "cwes": ["CWE-918"], "severity": "high",
            "ecosystem": "pip", "published_at": "2026-10-20T00:00:00Z", "threats": [threat],
            "repo": repo, "commit": commit, "parent": "f" * 40, "path": "src/client.py",
            "language": "python", "licence": "MIT", "function": "fetch_report"}
    return [dict(base, label=1, variant="pre_fix", code=pre,
                 provenance_url=f"https://github.com/{repo}/blob/{'f' * 40}/src/client.py"),
            dict(base, label=0, variant="post_fix", code=post,
                 provenance_url=f"https://github.com/{repo}/blob/{commit}/src/client.py")]


class BuildCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.raw = self.root / "raw"
        self.ref = self.root / "reference"
        self.out = self.root / "data"
        self.raw.mkdir()
        self.ref.mkdir()
        # A reference corpus standing in for Model A's and Model B's data.
        (self.ref / "train.jsonl").write_text(json.dumps(
            {"repo": "seen/by-model-b", "code": "def unrelated():\n    return 2\n",
             "code_sha256": "0" * 64}) + "\n", encoding="utf-8")
        self.exclusions = self.root / "exclusions.json"
        self.write_exclusions(verified=True)

    def tearDown(self):
        self.tmp.cleanup()

    def write_exclusions(self, verified, a_repos=(), b_repos=("seen/by-model-b",), b_ghsa=()):
        self.exclusions.write_text(json.dumps({
            "a_repos": list(a_repos), "b_repos": list(b_repos), "b_ghsa": list(b_ghsa),
            "b_commits": [], "a_generators": ["qwen3-4b"], "a_groups": [],
            "declared_sources": {"verified": verified, "why": "test fixture"},
        }), encoding="utf-8")

    def write_pairs(self, rows):
        with (self.raw / "ghsa_pairs.jsonl").open("w", encoding="utf-8") as fh:
            for r in rows:
                fh.write(json.dumps(r) + "\n")

    def run_build(self, *extra, provenance_gate=False):
        """`--allow-provenance-leak` is on by default here, and that is intentional.

        These fixtures are a handful of hand-written rows built to exercise one gate each, so they
        have disjoint repository populations and unpaired positives -- which is exactly what gate 3
        stops. Every test below would fail on gate 3 before reaching the gate it is actually about.
        Pass `provenance_gate=True` to leave the override off; `TestGates` has a case that does.
        """
        override = [] if provenance_gate else ["--allow-provenance-leak"]
        return subprocess.run(
            [sys.executable, "-P", str(SCRIPT), "--reference", str(self.ref),
             "--raw", str(self.raw), "--out", str(self.out),
             "--exclusions", str(self.exclusions), *override, *extra],
            capture_output=True, text=True, encoding="utf-8", cwd=str(HERE))


class TestGates(BuildCase):
    def _leaky_fixture(self):
        """Advisory pairs from `adv*` repositories and hard negatives from unrelated `benc*` ones:
        the repository predicts the label, which is the shortcut that cost v1 its code scope."""
        self.write_exclusions(verified=True)
        rows = []
        for i in range(12):
            pre = GOOD_FUNC.replace("report", f"report{i}")
            post = FIXED_FUNC.replace("report", f"report{i}")
            rows += pair(f"adv{i}/p{i}", f"GHSA-0000-0000-{i:04d}", f"{i:040x}", pre=pre, post=post)
        self.write_pairs(rows)
        with (self.raw / "mcp_benign_labelled.jsonl").open("w", encoding="utf-8") as fh:
            for i in range(10):
                fh.write(json.dumps({
                    "repo": f"benc{i}/c{i}", "path": "src/tool.py", "language": "python",
                    "licence": "MIT",
                    "provenance_url": f"https://github.com/benc{i}/c{i}/blob/main/src/tool.py",
                    "function": f"handler{i}", "threats": ["ssrf"], "label": 0,
                    "taint_verdict": "not_reachable",
                    "code": f"def handler{i}(url):\n    return requests.get(url, timeout={i + 5})\n",
                }) + "\n")

    def test_provenance_leakage_stops_the_build(self):
        """Gate 3, end to end. The build must stop, say what is wrong, and name the override."""
        self._leaky_fixture()
        proc = self.run_build(provenance_gate=True)
        out = proc.stdout + proc.stderr
        self.assertNotEqual(proc.returncode, 0, out)
        self.assertIn("provenance", out.lower())
        self.assertIn("--allow-provenance-leak", out)

    def test_the_provenance_override_is_recorded_in_the_manifest(self):
        """An override nobody can see afterwards is indistinguishable from a build that passed."""
        self._leaky_fixture()
        proc = self.run_build()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = json.loads((self.out / "MANIFEST.json").read_text(encoding="utf-8"))
        self.assertTrue(manifest["provenance_leak_allowed"])
        self.assertTrue(manifest["provenance_failing_threats"])
        self.assertIn("provenance", manifest)

    def test_unverified_sources_stop_the_build(self):
        self.write_exclusions(verified=False)
        self.write_pairs(pair("a/one", "GHSA-1111-1111-1111", "1" * 40))
        proc = self.run_build()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("verified is false", proc.stdout + proc.stderr)
        self.assertFalse((self.out / "fold0.jsonl").exists(), "nothing may be written")

    def test_the_override_builds_but_says_so(self):
        self.write_exclusions(verified=False)
        rows = []
        for i in range(12):
            pre = GOOD_FUNC.replace("report", f"report{i}")
            post = FIXED_FUNC.replace("report", f"report{i}")
            rows += pair(f"adv{i}/p{i}", f"GHSA-0000-0000-{i:04d}", f"{i:040x}", pre=pre, post=post)
        self.write_pairs(rows)
        proc = self.run_build("--allow-unverified-sources")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("WARNING", proc.stdout)
        manifest = json.loads((self.out / "MANIFEST.json").read_text(encoding="utf-8"))
        # The override must leave a trace in the output, not only in a console line nobody keeps.
        self.assertFalse(manifest["declared_sources_verified"])

    def clean_pairs(self, n=14):
        rows = []
        for i in range(n):
            pre = GOOD_FUNC.replace("report", f"report{i}")
            post = FIXED_FUNC.replace("report", f"report{i}")
            rows += pair(f"clean{i}/p{i}", f"GHSA-0000-0000-{i:04d}", f"{i:040x}",
                         pre=pre, post=post)
        return rows

    def rows_in(self, name):
        path = self.out / name
        return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]

    def test_a_row_from_an_excluded_repo_is_removed_and_recorded(self):
        # The brief says the build fails if an overlap *remains*, and remains is the operative
        # word. A row from a named repository is a mistake to remove, not a reason to abandon the
        # dataset -- but it has to be visible, so it is counted by reason in MANIFEST.json.
        rows = pair("seen/by-model-b", "GHSA-2222-2222-2222", "2" * 40) + self.clean_pairs()
        self.write_pairs(rows)
        proc = self.run_build()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("because a key list already names them", proc.stdout)
        manifest = json.loads((self.out / "MANIFEST.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["stats"]["dropped_by_key_list"], 2)
        self.assertTrue(any("seen/by-model-b" in k for k in manifest["dropped_by_key_list"]),
                        manifest["dropped_by_key_list"])
        for name in ("fold0.jsonl", "fold1.jsonl", "fold2.jsonl", "test_locked.jsonl"):
            for r in self.rows_in(name):
                self.assertNotEqual(r.get("repo"), "seen/by-model-b")

    def test_a_row_reusing_an_excluded_advisory_is_removed_and_recorded(self):
        self.write_exclusions(verified=True, b_ghsa=("GHSA-3333-3333-3333",))
        rows = pair("elsewhere/x", "GHSA-3333-3333-3333", "3" * 40) + self.clean_pairs()
        self.write_pairs(rows)
        proc = self.run_build()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = json.loads((self.out / "MANIFEST.json").read_text(encoding="utf-8"))
        self.assertIn("advisory already used by Model B", manifest["dropped_by_key_list"])

    def test_an_owner_whose_other_repo_is_excluded_is_also_removed(self):
        # Grouping is by owner, so exclusion is by owner: a different repository from an author
        # whose other work is listed is still that author's code, and one author's servers tend to
        # share a template.
        rows = pair("seen/some-other-repo", "GHSA-4444-4444-4444", "4" * 40) + self.clean_pairs()
        self.write_pairs(rows)
        proc = self.run_build()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = json.loads((self.out / "MANIFEST.json").read_text(encoding="utf-8"))
        self.assertTrue(any("owner named in a key list: seen" in k
                            for k in manifest["dropped_by_key_list"]),
                        manifest["dropped_by_key_list"])

    def test_an_overlap_the_key_lists_cannot_see_still_stops_the_build(self):
        # The case removal cannot help with, and the reason gate 2 keeps no override: the row names
        # a repository nobody listed, but its *code* is already in Model B's data. Only the content
        # hash catches that, and it has to be fatal.
        # Long enough to clear MIN_EVIDENCE_CHARS -- a 30-character snippet is dropped for length
        # before the overlap check ever sees it, which is how this test first passed for free.
        leaked = ("def already_in_model_b(target_url, token):\n"
                  "    headers = {'Authorization': 'Bearer ' + token}\n"
                  "    return requests.get(target_url, headers=headers, timeout=30)\n")
        self.assertGreater(len(leaked), 40)
        (self.ref / "train.jsonl").write_text(json.dumps(
            {"repo": "someone/never-listed", "code": leaked,
             "code_sha256": "1" * 64}) + "\n", encoding="utf-8")
        rows = self.clean_pairs()
        rows += pair("brand/new", "GHSA-9999-9999-9999", "9" * 40, pre=leaked, post=FIXED_FUNC)
        self.write_pairs(rows)
        proc = self.run_build()
        self.assertNotEqual(proc.returncode, 0, proc.stdout)
        self.assertIn("Model C's independence claim", proc.stdout + proc.stderr)
        self.assertIn("content_hash", proc.stderr)
        self.assertFalse((self.out / "fold0.jsonl").exists())


    def test_no_raw_files_at_all_is_a_clear_message_not_a_traceback(self):
        proc = self.run_build()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("run the harvest stages first", proc.stdout + proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def write_unmeasured_negatives(self, n=6):
        """The raw harvest shape: a sink function with no taint verdict and no label."""
        with (self.raw / "mcp_benign_code.jsonl").open("w", encoding="utf-8") as fh:
            for i in range(n):
                fh.write(json.dumps({
                    "repo": f"ben{i}/b{i}", "path": "src/tool.py", "language": "python",
                    "licence": "MIT",
                    "provenance_url": f"https://github.com/ben{i}/b{i}/blob/main/src/tool.py",
                    "function": f"handler{i}", "threats": ["ssrf"],
                    "code": f"def handler{i}(url):\n    return requests.get(url, timeout={i + 5})\n",
                    "sinks": ["requests.get"], "sanitizer_in_file": False,
                }) + "\n")

    def test_unmeasured_hard_negatives_are_ignored_by_default(self):
        # Every row in the raw harvest calls a risky sink in a server with no advisory. Whether
        # that is a false positive or an unreported vulnerability is what taint_label.py measures,
        # and the builder must not assume the generous answer.
        rows = []
        for i in range(12):
            pre = GOOD_FUNC.replace("report", f"report{i}")
            post = FIXED_FUNC.replace("report", f"report{i}")
            rows += pair(f"adv{i}/p{i}", f"GHSA-0000-0000-{i:04d}", f"{i:040x}", pre=pre, post=post)
        self.write_pairs(rows)
        self.write_unmeasured_negatives()
        proc = self.run_build()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("MISSING mcp_benign_labelled*.jsonl", proc.stdout)
        manifest = json.loads((self.out / "MANIFEST.json").read_text(encoding="utf-8"))
        self.assertTrue(manifest["hard_negatives_measured"])
        self.assertNotIn("mcp_benign", manifest["totals"]["by_source"])

    def test_the_override_uses_them_and_records_that_it_did(self):
        rows = []
        for i in range(12):
            pre = GOOD_FUNC.replace("report", f"report{i}")
            post = FIXED_FUNC.replace("report", f"report{i}")
            rows += pair(f"adv{i}/p{i}", f"GHSA-0000-0000-{i:04d}", f"{i:040x}", pre=pre, post=post)
        self.write_pairs(rows)
        self.write_unmeasured_negatives()
        proc = self.run_build("--allow-unmeasured-negatives")
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("UNMEASURED", proc.stdout)
        manifest = json.loads((self.out / "MANIFEST.json").read_text(encoding="utf-8"))
        self.assertFalse(manifest["hard_negatives_measured"])
        self.assertEqual(manifest["stats"]["unmeasured_negatives_used"], 6)

    def test_a_row_the_labeller_judged_exploitable_is_dropped(self):
        rows = []
        for i in range(12):
            pre = GOOD_FUNC.replace("report", f"report{i}")
            post = FIXED_FUNC.replace("report", f"report{i}")
            rows += pair(f"adv{i}/p{i}", f"GHSA-0000-0000-{i:04d}", f"{i:040x}", pre=pre, post=post)
        self.write_pairs(rows)
        with (self.raw / "mcp_benign_labelled.jsonl").open("w", encoding="utf-8") as fh:
            for i, (verdict, label) in enumerate([("not_reachable", 0), ("sanitized", 0),
                                                  ("reachable_unsanitized", None),
                                                  ("unknown", None), ("error", None)]):
                fh.write(json.dumps({
                    "repo": f"benc{i}/c{i}", "path": "src/tool.py", "language": "python",
                    "licence": "MIT",
                    "provenance_url": f"https://github.com/benc{i}/c{i}/blob/main/src/tool.py",
                    "function": f"handler{i}", "threats": ["ssrf"], "label": label,
                    "taint_verdict": verdict,
                    "code": f"def handler{i}(url):\n    return requests.get(url, timeout={i + 5})\n",
                }) + "\n")
        proc = self.run_build()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        manifest = json.loads((self.out / "MANIFEST.json").read_text(encoding="utf-8"))
        # The two safe verdicts are usable; the other three are counted out by reason.
        stats = manifest["stats"]
        self.assertEqual(stats.get("unmeasured or exploitable: reachable_unsanitized"), 1)
        self.assertEqual(stats.get("unmeasured or exploitable: unknown"), 1)
        self.assertEqual(stats.get("unmeasured or exploitable: error"), 1)

    def test_a_class_missing_from_a_fold_stops_the_build(self):
        rows = []
        for i in range(12):
            rows += pair(f"adv{i}/p{i}", f"GHSA-0000-0000-{i:04d}", f"{i:040x}")
        # One repository carries the only sql_injection rows, so it cannot reach three folds.
        rows += pair("a/lonely", "GHSA-0000-0000-9999", "9" * 40, threat="sql_injection")
        self.write_pairs(rows)
        proc = self.run_build()
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("missing from fold", proc.stdout + proc.stderr)


class TestSuccessfulBuild(BuildCase):
    def setUp(self):
        super().setUp()
        rows = []
        for i in range(24):
            # Vary the body so the rows are not internal duplicates of each other.
            pre = GOOD_FUNC.replace("report", f"report{i}")
            post = FIXED_FUNC.replace("report", f"report{i}")
            rows += pair(f"clean{i}/p{i}", f"GHSA-0000-0000-{i:04d}", f"{i:040x}",
                         pre=pre, post=post)
        self.write_pairs(rows)
        self.proc = self.run_build()
        self.assertEqual(self.proc.returncode, 0, self.proc.stdout + self.proc.stderr)
        self.manifest = json.loads((self.out / "MANIFEST.json").read_text(encoding="utf-8"))

    def rows_in(self, name):
        path = self.out / name
        return [json.loads(l) for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]

    def test_all_four_files_are_written(self):
        for name in ("fold0.jsonl", "fold1.jsonl", "fold2.jsonl", "test_locked.jsonl"):
            self.assertTrue((self.out / name).exists(), name)

    def test_the_overlap_check_reported_clean(self):
        self.assertIn("overlap check: clean on all four keys", self.proc.stdout)

    def test_no_repository_appears_in_two_files(self):
        where = {}
        for name in ("fold0.jsonl", "fold1.jsonl", "fold2.jsonl", "test_locked.jsonl"):
            for r in self.rows_in(name):
                self.assertNotIn(r["group"], {g for g, f in where.items() if f != name},
                                 f"{r['group']} is in {where.get(r['group'])} and {name}")
                where[r["group"]] = name

    def test_comments_were_stripped_from_the_code(self):
        rows = self.rows_in("fold0.jsonl")
        self.assertTrue(rows)
        self.assertTrue(all(r["comments_stripped"] for r in rows))

    def test_the_manifest_hash_matches_the_file_on_disk(self):
        import hashlib
        for name, info in self.manifest["files"].items():
            h = hashlib.sha256((self.out / name).read_bytes()).hexdigest()
            self.assertEqual(h, info["sha256"], name)

    def test_the_manifest_counts_match_the_files(self):
        for name, info in self.manifest["files"].items():
            self.assertEqual(info["rows"], len(self.rows_in(name)), name)

    def test_training_folds_are_balanced(self):
        for name in ("fold0.jsonl", "fold1.jsonl", "fold2.jsonl"):
            rows = self.rows_in(name)
            if not rows:
                continue
            positives = sum(r["label"] for r in rows)
            self.assertEqual(positives * 2, len(rows), f"{name}: {positives}/{len(rows)}")

    def test_the_build_is_reproducible(self):
        first = {n: i["sha256"] for n, i in self.manifest["files"].items()}
        proc = self.run_build()
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        again = json.loads((self.out / "MANIFEST.json").read_text(encoding="utf-8"))
        self.assertEqual(first, {n: i["sha256"] for n, i in again["files"].items()})

    def test_every_row_carries_the_exact_string_the_model_will_see(self):
        for name in ("fold0.jsonl", "test_locked.jsonl"):
            for r in self.rows_in(name):
                self.assertTrue(r["text"].startswith("[THREAT] "), r["text"][:80])
                for marker in ("[KIND]", "[TOOL]", "[EVIDENCE]"):
                    self.assertIn(marker, r["text"], name)

    def test_the_evidence_survives_into_the_text(self):
        # A row whose evidence was lost would be headers only, and would train the model to answer
        # from the threat name. The builder drops those; nothing that reaches a fold may be one.
        for r in self.rows_in("fold0.jsonl"):
            after = r["text"].split("[EVIDENCE]", 1)[1].strip()
            self.assertTrue(len(after) >= 20, r["text"][:120])
            self.assertIn(r["evidence"].strip().split("\n")[0][:30], r["text"])

    def test_the_header_names_the_tool_and_its_parameters(self):
        rows = [r for r in self.rows_in("fold0.jsonl") if r["kind"] == "code"]
        self.assertTrue(rows)
        self.assertIn("fetch_report(params:", rows[0]["text"])

    def test_no_analyzer_hint_reaches_the_model_input(self):
        # The same words the builder's own gate checks, asserted on the file that was written.
        for name in ("fold0.jsonl", "fold1.jsonl", "fold2.jsonl", "test_locked.jsonl"):
            for r in self.rows_in(name):
                head = r["text"].split("[EVIDENCE]")[0].lower()
                for word in ("[score]", "severity", "model_a", "model_b", "finding_id"):
                    self.assertNotIn(word, head, f"{name}: {r['text'][:120]}")

    def test_the_training_script_can_consume_what_the_builder_wrote(self):
        """The seam between the builder's output and train_c.py's input.

        This exact seam broke once already with release.py, which read predictions keyed by split
        and a `text` field that did not exist. Both failures would have surfaced only after a GPU
        run finished, so it is worth a test that needs no GPU: train_c keeps torch inside the
        functions that use it, so everything that decides what gets reported is importable here.
        """
        import sys
        sys.path.insert(0, str(HERE / "kaggle"))
        sys.path.insert(0, str(HERE.parents[1] / "model_c_service"))
        import train_c as tc

        rows = self.rows_in("fold0.jsonl")
        self.assertTrue(rows)
        for field in ("id", "label", "threat", "kind", "text", "source"):
            self.assertTrue(all(field in r for r in rows), field)

        # The stored text is used verbatim, not rebuilt -- that is what keeps the string trained on
        # identical to the one the parity check compares at 1e-3.
        texts = tc.build_texts(rows, None)
        self.assertEqual(texts, [r["text"] for r in rows])

        labels = [r["label"] for r in rows]
        probs = [0.9 if r["label"] else 0.05 for r in rows]
        block = tc.report_block(rows, labels, probs, 0.9, 0.1)
        for key in ("pr_auc", "roc_auc", "ece", "confirm_precision", "reject_npv",
                    "uncertain_rate", "by_threat", "by_language", "by_kind", "by_source"):
            self.assertIn(key, block)
        self.assertEqual(sum(v["n"] for v in block["by_threat"].values()), len(rows))

        base = tc.baselines(rows, labels, probs, 0.9, 0.1)
        self.assertIn("model_c_disagreement_on_analyzer_false_positives", base)

    def test_no_row_carries_a_score_or_severity_into_the_evidence(self):
        # Anti-bias rule 1 is enforced in textprep, but the dataset must not smuggle it in either:
        # severity is kept as a column for the decision rule and must stay out of the text.
        for name in ("fold0.jsonl", "test_locked.jsonl"):
            for r in self.rows_in(name):
                self.assertNotIn("severity", r)
                self.assertNotIn("score", r)


if __name__ == "__main__":
    unittest.main()
