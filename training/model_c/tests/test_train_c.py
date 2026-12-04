"""Tests for the training script's metrics, calibration and threshold choice.

Nothing here needs a GPU: `train_c.py` keeps torch and transformers inside the functions that use
them, so the parts that decide what gets *reported* are testable on a laptop. They need to be. Every
number in `RESULTS_model_c_v1.md` comes out of these functions, the gate in the brief is read off
one of them, and a wrong metric is invisible -- it produces a plausible number that nobody can
check against anything.
"""
import math
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE / "kaggle"))
sys.path.insert(0, str(HERE.parents[1] / "model_c_service"))

import train_c as tc


class TestPrAuc(unittest.TestCase):
    def test_perfect_ranking(self):
        self.assertAlmostEqual(tc.pr_auc([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9]), 1.0, places=6)

    def test_inverted_ranking_is_poor(self):
        self.assertLess(tc.pr_auc([1, 1, 0, 0], [0.1, 0.2, 0.8, 0.9]), 0.6)

    def test_all_negative_is_zero_not_a_crash(self):
        self.assertEqual(tc.pr_auc([0, 0, 0], [0.1, 0.5, 0.9]), 0.0)

    def test_all_positive_is_one(self):
        self.assertAlmostEqual(tc.pr_auc([1, 1, 1], [0.1, 0.5, 0.9]), 1.0, places=6)

    def test_a_hand_computed_case(self):
        # labels [1,0,1,0] in descending score order:
        #   rank 1, positive: recall 0.5, precision 1.000 -> 1.000 * 0.5 = 0.5
        #   rank 2, negative: recall unchanged, contributes nothing
        #   rank 3, positive: recall 1.0, precision 2/3   -> 0.667 * 0.5 = 0.3333
        # Average precision = 0.8333.
        self.assertAlmostEqual(tc.pr_auc([1, 0, 1, 0], [0.9, 0.8, 0.7, 0.6]), 5 / 6, places=6)

    def test_positives_ranked_last_score_near_the_prevalence(self):
        # 5 positives in 20 rows, all at the bottom. Average precision must be close to the 0.25
        # base rate, not above it -- a metric that rewarded this ordering would be wrong.
        labels = [0] * 15 + [1] * 5
        scores = [1 - i / 20 for i in range(20)]
        self.assertLess(tc.pr_auc(labels, scores), 0.30)


class TestRocAuc(unittest.TestCase):
    def test_perfect_and_inverted(self):
        self.assertAlmostEqual(tc.roc_auc([0, 0, 1, 1], [0.1, 0.2, 0.8, 0.9]), 1.0, places=6)
        self.assertAlmostEqual(tc.roc_auc([1, 1, 0, 0], [0.1, 0.2, 0.8, 0.9]), 0.0, places=6)

    def test_all_scores_tied_is_one_half(self):
        # Ties must average their ranks; counting them as wins would report 1.0 for a model that
        # outputs a constant.
        self.assertAlmostEqual(tc.roc_auc([0, 1, 0, 1], [0.5] * 4), 0.5, places=6)

    def test_one_class_only(self):
        self.assertEqual(tc.roc_auc([1, 1], [0.2, 0.8]), 0.0)


class TestRecallAtFpr(unittest.TestCase):
    def test_a_clean_separation_gives_full_recall(self):
        labels = [1] * 10 + [0] * 10
        scores = [0.9] * 10 + [0.1] * 10
        self.assertAlmostEqual(tc.recall_at_fpr(labels, scores, 0.05), 1.0, places=6)

    def test_the_budget_is_respected(self):
        # 20 negatives at 5% allows exactly one false positive. The top-scoring row is a negative,
        # so that one is spent immediately and only the positives below it can be recalled.
        labels = [0] + [1] * 10 + [0] * 19
        scores = [0.99] + [0.9 - i * 0.01 for i in range(10)] + [0.1] * 19
        self.assertAlmostEqual(tc.recall_at_fpr(labels, scores, 0.05), 1.0, places=6)

    def test_a_negative_heavy_top_gives_low_recall(self):
        labels = [0] * 5 + [1] * 10 + [0] * 15
        scores = [0.99] * 5 + [0.9] * 10 + [0.1] * 15
        self.assertLess(tc.recall_at_fpr(labels, scores, 0.05), 0.2)

    def test_degenerate_inputs(self):
        self.assertEqual(tc.recall_at_fpr([1, 1], [0.5, 0.6], 0.05), 0.0)
        self.assertEqual(tc.recall_at_fpr([0, 0], [0.5, 0.6], 0.05), 0.0)


class TestEce(unittest.TestCase):
    def test_a_perfectly_calibrated_set_is_near_zero(self):
        labels, probs = [], []
        for _ in range(100):
            labels.append(1)
            probs.append(1.0)
            labels.append(0)
            probs.append(0.0)
        self.assertLess(tc.ece(labels, probs), 1e-9)

    def test_confident_and_wrong_is_near_one(self):
        self.assertGreater(tc.ece([0] * 50, [1.0] * 50), 0.9)

    def test_every_row_lands_in_a_bin(self):
        # A row at exactly 0.0 must be counted; dropping it would understate the error.
        self.assertGreater(tc.ece([1] * 10, [0.0] * 10), 0.9)

    def test_empty(self):
        self.assertEqual(tc.ece([], []), 0.0)


class TestTemperature(unittest.TestCase):
    def test_an_overconfident_model_gets_a_temperature_above_one(self):
        # Logits far from zero but only 80% correct: the fix is to divide them down.
        labels = [1] * 80 + [0] * 20
        logits = [8.0] * 100
        t, after, before = tc.fit_temperature(labels, logits)
        self.assertGreater(t, 1.0)
        self.assertLess(after, before)

    def test_an_underconfident_model_gets_a_temperature_below_one(self):
        labels = [1] * 50 + [0] * 50
        logits = [0.2] * 50 + [-0.2] * 50
        t, after, before = tc.fit_temperature(labels, logits)
        self.assertLess(t, 1.0)
        self.assertLessEqual(after, before + 1e-9)

    def test_temperature_never_reorders_anything(self):
        # It is a monotone transform, so PR-AUC must be untouched. If calibration changed the
        # ranking it would be changing the model, not its confidence.
        labels = [1, 0, 1, 0, 1, 1, 0, 0]
        logits = [2.0, -1.0, 0.5, -3.0, 1.5, 0.2, -0.3, -2.0]
        before = tc.pr_auc(labels, tc.probs_from(logits, 1.0))
        after = tc.pr_auc(labels, tc.probs_from(logits, 2.7))
        self.assertAlmostEqual(before, after, places=9)

    def test_probs_from_matches_the_service_formula(self):
        # model_c.py computes sigmoid(logit / T). A mismatch here is a parity failure at 1e-3.
        for z in (-5.0, -0.3, 0.0, 1.7, 12.0):
            for t in (0.5, 1.0, 2.3):
                self.assertAlmostEqual(tc.probs_from([z], t)[0],
                                       1.0 / (1.0 + math.exp(-z / t)), places=12)

    def test_extreme_logits_do_not_overflow(self):
        self.assertAlmostEqual(tc.probs_from([1e9], 1.0)[0], 1.0, places=9)
        self.assertAlmostEqual(tc.probs_from([-1e9], 1.0)[0], 0.0, places=9)


class TestThresholdChoice(unittest.TestCase):
    def setUp(self):
        # 60 positives at high probability, 40 negatives at low -- separable, so a threshold
        # reaching 0.90 precision exists.
        self.labels = [1] * 60 + [0] * 40
        self.probs = [0.80 + i * 0.002 for i in range(60)] + [0.05 + i * 0.002 for i in range(40)]

    def test_t_c_reaches_the_target(self):
        got = tc.choose_t_c(self.labels, self.probs)
        self.assertIsNotNone(got)
        t, precision, n = got
        self.assertGreaterEqual(precision, 0.90)
        self.assertGreaterEqual(n, 20)

    def test_t_c_is_the_lowest_threshold_that_works(self):
        # Any higher threshold also meets the target but confirms fewer findings, and every
        # unconfirmed finding is work pushed back onto the reviewer.
        t, _, n = tc.choose_t_c(self.labels, self.probs)
        lower = [p for p in sorted(set(round(p, 4) for p in self.probs)) if p < t]
        for candidate in lower[-5:]:
            confirmed = [y for y, p in zip(self.labels, self.probs) if p >= candidate]
            if len(confirmed) >= 20:
                self.assertLess(sum(confirmed) / len(confirmed), 0.90)

    def test_t_r_reaches_the_npv_target(self):
        got = tc.choose_t_r(self.labels, self.probs)
        self.assertIsNotNone(got)
        _t, npv, n = got
        self.assertGreaterEqual(npv, 0.90)
        self.assertGreaterEqual(n, 20)

    def test_an_unreachable_target_returns_none_rather_than_a_pretend_threshold(self):
        # A model with no signal at all: the caller must see the gate fail, not a quiet 0.5.
        labels = [i % 2 for i in range(100)]
        probs = [0.5] * 100
        self.assertIsNone(tc.choose_t_c(labels, probs))
        self.assertIsNone(tc.choose_t_r(labels, probs))

    def test_a_tiny_confirmed_set_is_not_accepted(self):
        # Three rows at 0.99 giving 100% precision is not evidence of 0.90 precision.
        labels = [1, 1, 1] + [0] * 97
        probs = [0.99, 0.99, 0.99] + [0.4] * 97
        self.assertIsNone(tc.choose_t_c(labels, probs))

    def test_decisions_respect_the_two_thresholds(self):
        self.assertEqual(tc.decisions([0.95, 0.5, 0.02], 0.9, 0.1),
                         ["confirm", "uncertain", "reject"])

    def test_a_probability_exactly_on_a_threshold_decides(self):
        # The service uses p >= t_c and p <= t_r; the boundary must not fall into uncertain.
        self.assertEqual(tc.decisions([0.9, 0.1], 0.9, 0.1), ["confirm", "reject"])


class TestReportBlock(unittest.TestCase):
    def rows(self, n):
        return [{"threat": "ssrf" if i % 2 else "command_injection",
                 "language": "python", "kind": "code", "source": "ghsa_pre_fix"}
                for i in range(n)]

    def test_the_block_carries_everything_the_results_file_needs(self):
        labels = [1] * 30 + [0] * 30
        probs = [0.9] * 30 + [0.05] * 30
        block = tc.report_block(self.rows(60), labels, probs, 0.9, 0.1)
        for key in ("n", "positives", "pr_auc", "roc_auc", "recall_at_5pct_fpr", "ece",
                    "confirm_precision", "reject_npv", "uncertain_rate",
                    "by_threat", "by_language", "by_kind", "by_source"):
            self.assertIn(key, block)

    def test_slices_sum_back_to_the_total(self):
        labels = [1] * 30 + [0] * 30
        probs = [0.9] * 30 + [0.05] * 30
        block = tc.report_block(self.rows(60), labels, probs, 0.9, 0.1)
        self.assertEqual(sum(v["n"] for v in block["by_threat"].values()), block["n"])

    def test_an_empty_confirm_set_reports_none_not_zero(self):
        # Reporting 0.0 precision for "nothing was confirmed" would read as a failing model.
        block = tc.report_block(self.rows(10), [1] * 10, [0.5] * 10, 0.9, 0.1)
        self.assertIsNone(block["confirm_precision"])
        self.assertEqual(block["uncertain_rate"], 1.0)


class TestBaselines(unittest.TestCase):
    def test_always_agree_precision_is_the_base_rate(self):
        labels = [1] * 40 + [0] * 60
        got = tc.baselines([{}] * 100, labels, [0.5] * 100, 0.9, 0.1)
        self.assertAlmostEqual(got["always_agree_with_analyzer"]["confirm_precision"], 0.4)

    def test_disagreement_counts_only_real_false_positives(self):
        # 10 true positives the model confirms, 10 false positives it rejects -> disagreement 1.0.
        labels = [1] * 10 + [0] * 10
        probs = [0.95] * 10 + [0.02] * 10
        got = tc.baselines([{}] * 20, labels, probs, 0.9, 0.1)
        self.assertAlmostEqual(got["model_c_disagreement_on_analyzer_false_positives"], 1.0)

    def test_a_rubber_stamp_model_scores_zero_disagreement(self):
        # Confirms everything, including every false positive. This is the failure that looks like
        # success, so the number has to be reported.
        labels = [1] * 10 + [0] * 10
        got = tc.baselines([{}] * 20, labels, [0.99] * 20, 0.9, 0.1)
        self.assertAlmostEqual(got["model_c_disagreement_on_analyzer_false_positives"], 0.0)


class TestReleaseHandover(unittest.TestCase):
    """The three interfaces between this script and `model_c_service/release.py`.

    All three were wrong when first written, and none of them would have failed loudly: release.py
    would have built an empty parity fixture, or stopped on a missing `text` field, hours after
    training finished on a GPU budget.
    """

    @classmethod
    def setUpClass(cls):
        cls.release = (HERE.parents[1] / "model_c_service" / "release.py").read_text(
            encoding="utf-8")
        cls.parity = (HERE.parents[1] / "model_c_service" / "parity_check.py").read_text(
            encoding="utf-8")
        cls.train = (HERE / "kaggle" / "train_c.py").read_text(encoding="utf-8")

    def test_release_expects_predictions_keyed_by_split(self):
        # `for split, items in sorted(preds.items())` -- a flat list would iterate nothing useful.
        self.assertIn("preds.items()", self.release)
        self.assertIn('"test_locked": [', self.train)

    def test_release_reads_a_text_field_from_the_dataset(self):
        self.assertIn('row["text"]', self.release)
        builder = (HERE / "build_c_dataset.py").read_text(encoding="utf-8")
        self.assertIn('row["text"] = built["text"]', builder)
        self.assertIn("def add_model_text", builder)

    def test_release_reads_p_from_each_prediction(self):
        self.assertIn('float(x["p"])', self.release)
        self.assertIn('"p": p', self.train)

    def test_parity_check_reads_jsonl_and_the_training_script_writes_no_rival_fixture(self):
        self.assertIn(".jsonl", self.parity)
        # One fixture format, built in one place.
        self.assertNotIn("parity_cases.json", self.train)

    def test_the_tolerance_is_the_one_the_plan_fixes(self):
        self.assertIn("TOL = 1e-3", self.parity)


class TestServingContract(unittest.TestCase):
    """The script must agree with model_c_service, not merely resemble it."""

    def test_the_default_window_comes_from_the_service_s_own_config(self):
        import textprep
        self.assertEqual(textprep.DEFAULT_CONFIG["max_len"], 1024)
        self.assertEqual(textprep.DEFAULT_CONFIG["stride"], 768)
        self.assertEqual(textprep.DEFAULT_CONFIG["max_windows"], 4)

    def test_the_grids_are_the_ones_the_plan_fixes(self):
        self.assertEqual(tc.LR_GRID, (2e-5, 3e-5))
        self.assertEqual(tc.EPOCH_GRID, (2, 3))

    def test_the_targets_are_the_ones_the_plan_fixes(self):
        self.assertEqual(tc.TARGET_CONFIRM_PRECISION, 0.90)
        self.assertEqual(tc.TARGET_REJECT_NPV, 0.90)
        self.assertEqual(tc.FPR_FOR_RECALL, 0.05)


class TestResolveDir(unittest.TestCase):
    """Finding the data directory by its contents.

    Kernel version 1 came out of the queue after hours and died in 1.06 seconds on
    `--data is not a directory: /kaggle/input/model-c-data`, while the kernel's own
    dataset_sources named that dataset and `kaggle datasets status` said `ready`. The old check
    could only report the path it wanted, so the message accused the one thing that was already
    true, and disproving it cost another queue wait.
    """

    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.saved = tc.KAGGLE_INPUT
        self.addCleanup(lambda: setattr(tc, "KAGGLE_INPUT", self.saved))

    def mount(self, name, *files):
        d = self.root / name
        d.mkdir(parents=True, exist_ok=True)
        for f in files:
            (d / f).write_text("x", encoding="utf-8")
        return d

    def test_the_preferred_directory_wins_when_it_holds_the_marker(self):
        d = self.mount("model-c-data", "fold0.jsonl")
        tc.KAGGLE_INPUT = self.root
        self.assertEqual(tc.resolve_dir("--data", str(d), "fold0.jsonl"), d)

    def test_a_directory_that_exists_but_lacks_the_marker_is_not_accepted(self):
        # The old check only asked `is_dir()`, so an empty mount passed it and the run failed
        # later, on a missing file, with no hint that the dataset was the wrong one.
        empty = self.mount("model-c-data")
        real = self.mount("model-c-data-v2", "fold0.jsonl")
        tc.KAGGLE_INPUT = self.root
        self.assertEqual(tc.resolve_dir("--data", str(empty), "fold0.jsonl"), real)

    def test_a_dataset_mounted_under_another_name_is_found(self):
        real = self.mount("model-c-data-2026", "fold0.jsonl")
        tc.KAGGLE_INPUT = self.root
        self.assertEqual(tc.resolve_dir("--data", "/kaggle/input/model-c-data", "fold0.jsonl"),
                         real)

    def test_nothing_mounted_says_so_and_lists_what_is_there(self):
        self.mount("some-other-dataset", "unrelated.csv")
        tc.KAGGLE_INPUT = self.root
        with self.assertRaises(SystemExit) as cm:
            tc.resolve_dir("--data", "/kaggle/input/model-c-data", "fold0.jsonl")
        msg = str(cm.exception)
        # The listing is the whole point: it distinguishes "not attached" from "attached under a
        # different name" without spending a second queue wait to find out which.
        self.assertIn("some-other-dataset", msg)
        self.assertIn("kernel-only", msg)

    def test_two_candidates_refuse_to_guess(self):
        self.mount("a", "fold0.jsonl")
        self.mount("b", "fold0.jsonl")
        tc.KAGGLE_INPUT = self.root
        with self.assertRaises(SystemExit) as cm:
            tc.resolve_dir("--data", "/kaggle/input/model-c-data", "fold0.jsonl")
        self.assertIn("ambiguous", str(cm.exception))

    def test_off_kaggle_the_error_does_not_talk_about_kaggle_mounts(self):
        tc.KAGGLE_INPUT = self.root / "does-not-exist"
        with self.assertRaises(SystemExit) as cm:
            tc.resolve_dir("--data", str(self.root / "nope"), "fold0.jsonl")
        self.assertIn("not a Kaggle kernel", str(cm.exception))

    def test_the_code_directory_uses_its_own_marker(self):
        d = self.mount("model-c-data", "textprep.py")
        tc.KAGGLE_INPUT = self.root
        self.assertEqual(tc.resolve_dir("--code", str(d), "textprep.py"), d)


if __name__ == "__main__":
    unittest.main()


class TestReconcileThresholds(unittest.TestCase):
    """The crossing that ended the first full run, and the rule that resolves it.

    The 200-row smoke run produced t_c 0.6459 / t_r 0.1763 and was fine. The 8,069-row run
    produced t_c 0.5255 / t_r 0.6109 -- crossed -- because confirm precision and reject NPV both
    held through the middle of the range, so each threshold ran past the other. decisions() tests
    confirm first, so a crossed pair never returns "uncertain" and silently reports the ambiguous
    middle as confirmed. These tests pin the rule that turns the overlap into the band.
    """

    def test_disjoint_pair_is_left_alone(self):
        t_c, t_r, overlap = tc.reconcile_thresholds(0.6459, 0.1763, [0.1, 0.5, 0.9])
        self.assertEqual((t_c, t_r), (0.6459, 0.1763))
        self.assertIsNone(overlap)

    def test_crossed_pair_is_swapped_so_the_overlap_becomes_the_band(self):
        t_c, t_r, overlap = tc.reconcile_thresholds(0.5255, 0.6109, [0.1, 0.55, 0.9])
        self.assertEqual((t_c, t_r), (0.6109, 0.5255))
        self.assertTrue(overlap["crossed"])
        self.assertEqual(overlap["fitted_t_c"], 0.5255)
        self.assertEqual(overlap["fitted_t_r"], 0.6109)

    def test_the_result_always_satisfies_the_services_validator(self):
        for t_c, t_r in ((0.5255, 0.6109), (0.6459, 0.1763), (0.5, 0.5)):
            got_c, got_r, _ = tc.reconcile_thresholds(t_c, t_r, [0.1, 0.3, 0.5, 0.7, 0.9])
            self.assertTrue(0.0 <= got_r < got_c <= 1.0,
                            f"reconciling ({t_c}, {t_r}) gave an invalid pair ({got_c}, {got_r})")

    def test_equal_thresholds_get_a_band_rather_than_a_zero_width_one(self):
        t_c, t_r, overlap = tc.reconcile_thresholds(0.5, 0.5, [0.2, 0.4, 0.5, 0.8])
        self.assertEqual(t_c, 0.5)
        self.assertEqual(t_r, 0.4)        # the next score below, not 0.5
        self.assertLess(t_r, t_c)
        self.assertIn("zero-width", overlap["rule"])

    def test_equal_thresholds_with_nothing_below_refuse_to_invent_a_band(self):
        with self.assertRaises(SystemExit):
            tc.reconcile_thresholds(0.3, 0.3, [0.3, 0.5, 0.9])

    def test_swapping_cannot_lower_either_achieved_metric(self):
        """The point of the rule: each decision set loses only its most ambiguous edge."""
        labels = [0] * 60 + [1] * 60
        probs = [i / 119 for i in range(120)]
        fitted_c, fitted_r = 0.4, 0.6        # deliberately crossed
        t_c, t_r, overlap = tc.reconcile_thresholds(fitted_c, fitted_r, probs)
        self.assertIsNotNone(overlap)

        def achieved(tc_, tr_):
            dec = tc.decisions(probs, tc_, tr_)
            conf = [y for y, d in zip(labels, dec) if d == "confirm"]
            rej = [y for y, d in zip(labels, dec) if d == "reject"]
            return (sum(conf) / len(conf) if conf else 1.0,
                    sum(1 for y in rej if y == 0) / len(rej) if rej else 1.0)

        before_p, before_n = achieved(fitted_c, fitted_r)
        after_p, after_n = achieved(t_c, t_r)
        self.assertGreaterEqual(after_p, before_p)
        self.assertGreaterEqual(after_n, before_n)

    def test_crossed_pair_stops_returning_everything_as_a_decision(self):
        """A crossed pair has no uncertain band at all; the reconciled pair does."""
        probs = [i / 99 for i in range(100)]
        crossed = tc.decisions(probs, 0.4, 0.6)
        self.assertEqual(crossed.count("uncertain"), 0)
        t_c, t_r, _ = tc.reconcile_thresholds(0.4, 0.6, probs)
        self.assertGreater(tc.decisions(probs, t_c, t_r).count("uncertain"), 0)
