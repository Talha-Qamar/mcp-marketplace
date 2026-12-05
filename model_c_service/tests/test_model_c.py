"""Tests for Model C's decision rule and service handlers.

  cd model_c_service && python -m unittest discover -s tests      (or: python -m pytest tests)

The rule is a pure function of the per-finding decisions, so everything below runs without weights.
TestNeverChangesAVerdict is the one that matters most: Model C is advisory, and the moment it emits
a finding of its own, a policy rule can act on it and the determinism claim (spec D2, FR-5.8) dies.
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import model_c  # noqa: E402
import serve  # noqa: E402
import textprep  # noqa: E402


def fid(n):
    """Distinct, contract-shaped finding ids. Must be injective: the rule deduplicates ids, so a
    collision here would silently shrink the fixtures."""
    return "sha256:" + format(n, "064x")


def pf(n, decision, p=0.5, severity="medium", threat="command_injection", slot="model_b"):
    return {"finding_id": fid(n), "slot": slot, "threat": threat,
            "severity": severity, "decision": decision, "p": p}


def finding(n, threat="command_injection", severity="medium", slot="model_b", **over):
    out = {"finding_id": fid(n), "slot": slot, "threat": threat, "severity": severity,
           "score": 0.6, "summary": "...",
           "location": {"file": "srv.py", "line": 2, "tool_id": "t1",
                        "function": {"name": "run_cmd", "start_line": 1, "end_line": 2}}}
    out.update(over)
    return out


BUNDLE = {
    "server": {"name": "demo", "description": "A demo server."},
    "files": [{"path": "srv.py", "language": "python",
               "content": "def run_cmd(cmd):\n    return subprocess.run(cmd, shell=True)\n"}],
    "tools": [{"tool_id": "t1", "name": "run_cmd", "description": "Runs a shell command.",
               "description_resolved": True, "language": "python", "file": "srv.py",
               "input_schema": {"properties": {"cmd": {"description": "The command."}}},
               "handler": {"name": "run_cmd", "start_line": 1, "end_line": 2}}],
}


class TestDecideFinding(unittest.TestCase):
    def test_confirm_reject_uncertain(self):
        self.assertEqual(model_c.decide_finding(0.95, 0.9, 0.1), "confirm")
        self.assertEqual(model_c.decide_finding(0.05, 0.9, 0.1), "reject")
        self.assertEqual(model_c.decide_finding(0.50, 0.9, 0.1), "uncertain")

    def test_thresholds_are_inclusive(self):
        self.assertEqual(model_c.decide_finding(0.9, 0.9, 0.1), "confirm")
        self.assertEqual(model_c.decide_finding(0.1, 0.9, 0.1), "reject")

    def test_just_inside_the_band_is_uncertain(self):
        self.assertEqual(model_c.decide_finding(0.8999, 0.9, 0.1), "uncertain")
        self.assertEqual(model_c.decide_finding(0.1001, 0.9, 0.1), "uncertain")


class TestReviewFindingIds(unittest.TestCase):
    def test_only_review_reasons_count(self):
        reasons = [{"rule": "a", "verdict": "REVIEW", "finding_ids": [fid(1)]},
                   {"rule": "b", "verdict": "FAIL", "finding_ids": [fid(2)]}]
        ids, idless = model_c.review_finding_ids(reasons)
        self.assertEqual(ids, [fid(1)])
        self.assertFalse(idless)

    def test_evidence_only_reasons_are_ignored(self):
        """verdict null = the policy recorded it but did not act on it."""
        reasons = [{"rule": "capped", "verdict": None, "finding_ids": [fid(9)]},
                   {"rule": "a", "verdict": "REVIEW", "finding_ids": [fid(1)]}]
        ids, idless = model_c.review_finding_ids(reasons)
        self.assertEqual(ids, [fid(1)])
        self.assertFalse(idless)

    def test_order_preserved_and_deduplicated(self):
        reasons = [{"verdict": "REVIEW", "finding_ids": [fid(2), fid(1)]},
                   {"verdict": "REVIEW", "finding_ids": [fid(1), fid(3)]}]
        ids, _ = model_c.review_finding_ids(reasons)
        self.assertEqual(ids, [fid(2), fid(1), fid(3)])

    def test_review_reason_without_ids_is_flagged(self):
        ids, idless = model_c.review_finding_ids([{"verdict": "REVIEW", "finding_ids": []}])
        self.assertEqual(ids, [])
        self.assertTrue(idless)

    def test_missing_finding_ids_key_counts_as_idless(self):
        _, idless = model_c.review_finding_ids([{"rule": "coverage", "verdict": "REVIEW"}])
        self.assertTrue(idless)

    def test_empty_and_none(self):
        self.assertEqual(model_c.review_finding_ids([]), ([], False))
        self.assertEqual(model_c.review_finding_ids(None), ([], False))


class TestSelectFindings(unittest.TestCase):
    def test_picks_only_findings_that_drove_review(self):
        ctx = {"reasons": [{"verdict": "REVIEW", "finding_ids": [fid(1)]}],
               "findings": [finding(1), finding(2)]}
        picked, idless, unscorable, dropped = model_c.select_findings(ctx)
        self.assertEqual([f["finding_id"] for f in picked], [fid(1)])
        self.assertEqual((idless, unscorable, dropped), (False, [], 0))

    def test_review_id_with_no_matching_finding_is_unscorable(self):
        ctx = {"reasons": [{"verdict": "REVIEW", "finding_ids": [fid(1), fid(7)]}],
               "findings": [finding(1)]}
        picked, _, unscorable, _ = model_c.select_findings(ctx)
        self.assertEqual([f["finding_id"] for f in picked], [fid(1)])
        self.assertEqual(unscorable, [fid(7)])

    def test_cap_is_reported(self):
        ids = [fid(i) for i in range(model_c.MAX_FINDINGS + 5)]
        ctx = {"reasons": [{"verdict": "REVIEW", "finding_ids": ids}],
               "findings": [finding(i) for i in range(model_c.MAX_FINDINGS + 5)]}
        picked, _, _, dropped = model_c.select_findings(ctx)
        self.assertEqual(len(picked), model_c.MAX_FINDINGS)
        self.assertEqual(dropped, 5)


class TestRecommendRule(unittest.TestCase):
    def test_confirmed_medium_rejects(self):
        r = model_c.recommend([pf(1, "confirm", 0.93, "medium")], idless_review=False)
        self.assertEqual(r["decision"], "reject")

    def test_confirmed_high_rejects(self):
        r = model_c.recommend([pf(1, "confirm", 0.99, "high")], idless_review=False)
        self.assertEqual(r["decision"], "reject")

    def test_confirmed_low_severity_does_not_reject(self):
        """The rule is severity >= medium; a confirmed low finding is not grounds to reject."""
        r = model_c.recommend([pf(1, "confirm", 0.93, "low")], idless_review=False)
        self.assertEqual(r["decision"], "uncertain")

    def test_confirmed_severe_rejects_even_alongside_an_idless_reason(self):
        """A confirmed serious finding stands on its own; the coverage gap does not soften it."""
        r = model_c.recommend([pf(1, "confirm", 0.93, "high")], idless_review=True)
        self.assertEqual(r["decision"], "reject")

    def test_all_rejected_approves(self):
        r = model_c.recommend([pf(1, "reject", 0.02), pf(2, "reject", 0.03)], idless_review=False)
        self.assertEqual(r["decision"], "approve")

    def test_all_rejected_but_idless_review_is_uncertain(self):
        r = model_c.recommend([pf(1, "reject", 0.02)], idless_review=True)
        self.assertEqual(r["decision"], "uncertain")

    def test_all_rejected_but_unscorable_is_uncertain(self):
        r = model_c.recommend([pf(1, "reject", 0.02)], idless_review=False, unscorable=[fid(7)])
        self.assertEqual(r["decision"], "uncertain")

    def test_one_uncertain_blocks_approve(self):
        r = model_c.recommend([pf(1, "reject", 0.02), pf(2, "uncertain", 0.5)], idless_review=False)
        self.assertEqual(r["decision"], "uncertain")

    def test_nothing_scorable_is_uncertain(self):
        r = model_c.recommend([], idless_review=True)
        self.assertEqual(r["decision"], "uncertain")

    def test_no_findings_and_no_idless_is_uncertain_not_approve(self):
        """Approving on an empty basis would be an unearned clean bill of health."""
        r = model_c.recommend([], idless_review=False)
        self.assertEqual(r["decision"], "uncertain")

    def test_unknown_severity_is_treated_as_lowest(self):
        r = model_c.recommend([pf(1, "confirm", 0.93, None)], idless_review=False)
        self.assertEqual(r["decision"], "uncertain")


class TestRecommendOutput(unittest.TestCase):
    def test_per_finding_matches_the_contract_fields_exactly(self):
        r = model_c.recommend([pf(1, "confirm", 0.9312)], idless_review=False)
        self.assertEqual(sorted(r["per_finding"][0]),
                         ["decision", "finding_id", "p", "slot", "threat"])

    def test_severity_is_not_published_in_per_finding(self):
        """Severity belongs to the finding the policy produced; repeating it here would imply
        Model C assessed it, and it never saw it."""
        r = model_c.recommend([pf(1, "confirm", 0.9, "high")], idless_review=False)
        self.assertNotIn("severity", r["per_finding"][0])

    def test_rationale_has_one_line_per_finding(self):
        r = model_c.recommend([pf(1, "confirm", 0.93), pf(2, "reject", 0.01)], idless_review=False)
        lines = r["rationale"].split("\n")
        self.assertEqual(sum(1 for ln in lines if " p=" in ln), 2)

    def test_rationale_reports_id_decision_and_probability(self):
        line = [ln for ln in model_c.recommend([pf(1, "confirm", 0.93)], idless_review=False)
                ["rationale"].split("\n") if " p=" in ln][0]
        self.assertIn("confirm", line)
        self.assertIn("p=0.93", line)
        self.assertIn(fid(1)[:20], line)

    def test_rationale_says_it_is_advisory(self):
        r = model_c.recommend([pf(1, "reject", 0.01)], idless_review=False)
        self.assertIn("never changes", r["rationale"])

    def test_rationale_names_the_idless_reason(self):
        r = model_c.recommend([], idless_review=True)
        self.assertIn("without a finding", r["rationale"])

    def test_reject_cites_only_the_confirmed_findings(self):
        r = model_c.recommend([pf(1, "confirm", 0.93, "high"), pf(2, "reject", 0.01)], idless_review=False)
        self.assertEqual(r["cited_finding_ids"], [fid(1)])

    def test_approve_cites_everything_it_cleared(self):
        r = model_c.recommend([pf(1, "reject", 0.02), pf(2, "reject", 0.03)], idless_review=False)
        self.assertEqual(r["cited_finding_ids"], [fid(1), fid(2)])

    def test_uncertain_does_not_cite_findings_it_rejected(self):
        r = model_c.recommend([pf(1, "reject", 0.02), pf(2, "uncertain", 0.5)], idless_review=False)
        self.assertEqual(r["cited_finding_ids"], [fid(2)])

    def test_probability_is_rounded_not_truncated_to_the_threshold(self):
        r = model_c.recommend([pf(1, "confirm", 0.9312345678)], idless_review=False)
        self.assertEqual(r["per_finding"][0]["p"], 0.931235)

    def test_deterministic(self):
        args = ([pf(1, "confirm", 0.93), pf(2, "uncertain", 0.4)], True, [fid(7)])
        a = model_c.recommend(args[0], idless_review=args[1], unscorable=args[2])
        b = model_c.recommend(args[0], idless_review=args[1], unscorable=args[2])
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))


class TestStubScorer(unittest.TestCase):
    def setUp(self):
        self.m = model_c.StubScorer()

    def test_deterministic(self):
        self.assertEqual(self.m.score(["a", "b"]), self.m.score(["a", "b"]))

    def test_probabilities_in_range(self):
        for p in self.m.score(["a", "b", "c"]):
            self.assertTrue(0.0 <= p <= 1.0)

    def test_does_not_impersonate_a_trained_model(self):
        self.assertEqual(self.m.engine, "heuristic")
        self.assertIn("stub", self.m.version)

    def test_config_is_valid(self):
        self.assertEqual(textprep.validate_config(self.m.cfg), [])

    def test_self_test_passes(self):
        self.assertTrue(self.m.self_test()["ok"])


class TestServiceHandlers(unittest.TestCase):
    def setUp(self):
        self.identity, self.health, self.analyze = serve.make_handlers(model_c.StubScorer())
        self.ctx = {"verdict": "REVIEW",
                    "reasons": [{"rule": "score_threshold", "verdict": "REVIEW",
                                 "finding_ids": [fid(1)]}],
                    "findings": [finding(1)]}

    def test_health_has_the_contract_fields(self):
        h = self.health()
        for key in ("id", "display_name", "version", "artifact_hash", "engine",
                    "consumes", "languages", "threats", "contract_version"):
            self.assertIn(key, h)
        self.assertEqual(h["id"], "model_c")
        self.assertTrue(h["artifact_hash"].startswith("sha256:"))
        self.assertEqual(len(h["artifact_hash"]), 71)

    def test_health_declares_it_reads_findings(self):
        """conformance.js gates its triage checks on this."""
        self.assertIn("findings", self.health()["consumes"])

    def test_analyze_returns_a_recommendation(self):
        out = self.analyze(BUNDLE, self.ctx)
        self.assertEqual(out["status"], "ok")
        self.assertIn("recommendation", out)
        self.assertEqual(len(out["recommendation"]["per_finding"]), 1)

    def test_empty_context_is_not_applicable(self):
        out = self.analyze(BUNDLE, {})
        self.assertEqual(out["status"], "not_applicable")
        self.assertNotIn("recommendation", out)

    def test_unscorable_finding_makes_the_status_partial(self):
        ctx = dict(self.ctx, findings=[])
        self.assertEqual(self.analyze(BUNDLE, ctx)["status"], "partial")

    def test_stub_warns_in_every_result(self):
        out = self.analyze(BUNDLE, self.ctx)
        self.assertTrue(any("STAND-IN" in n for n in out["coverage"]["notes"]))
        self.assertIn("STAND-IN", out["recommendation"]["rationale"])

    def test_deterministic_across_calls(self):
        a = self.analyze(BUNDLE, self.ctx)
        b = self.analyze(BUNDLE, self.ctx)
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))

    def test_severity_comes_from_the_finding_not_the_model(self):
        """The model input carries no severity; the decision rule reads it off the policy finding."""
        ctx = dict(self.ctx, findings=[finding(1, severity="low")])
        out = self.analyze(BUNDLE, ctx)
        self.assertNotIn("severity", out["recommendation"]["per_finding"][0])
        self.assertNotEqual(out["recommendation"]["decision"], "reject")


class TestNeverChangesAVerdict(unittest.TestCase):
    """Spec D2 / FR-5.8. A triage analyzer that emits a finding gives a policy rule something to
    act on, which would make the verdict depend on Model C. It must never do that."""

    def setUp(self):
        _, _, self.analyze = serve.make_handlers(model_c.StubScorer())

    def _contexts(self):
        base = [{"rule": "score_threshold", "verdict": "REVIEW", "finding_ids": [fid(1)]}]
        yield {"reasons": base, "findings": [finding(1)]}
        yield {"reasons": base, "findings": [finding(1, severity="high")]}
        yield {"reasons": base, "findings": []}
        yield {"reasons": base + [{"rule": "coverage", "verdict": "REVIEW", "finding_ids": []}],
               "findings": [finding(1)]}
        yield {"reasons": [{"rule": "coverage", "verdict": "REVIEW", "finding_ids": []}],
               "findings": []}
        yield {"reasons": [{"rule": "x", "verdict": None, "finding_ids": [fid(1)]}],
               "findings": [finding(1)]}

    def test_never_emits_a_finding(self):
        for ctx in self._contexts():
            self.assertEqual(self.analyze(BUNDLE, ctx)["findings"], [], ctx)

    def test_never_errors_on_a_malformed_context(self):
        """A triage crash must not take a scan down: the kit turns an exception into status=error,
        but these shapes should not get that far."""
        for ctx in ({"reasons": None}, {"reasons": []}, {"reasons": [{}]},
                    {"reasons": [{"verdict": "REVIEW"}], "findings": None},
                    {"reasons": [{"verdict": "REVIEW", "finding_ids": [fid(1)]}]}):
            out = self.analyze(BUNDLE, ctx)
            self.assertIn(out["status"], ("ok", "partial", "not_applicable"), ctx)
            self.assertEqual(out["findings"], [])


class TestManualChecks(unittest.TestCase):
    """A coverage-gap REVIEW is the case Model C can least afford to be vague about: it cannot
    clear it, so naming the exact file or tool is the only useful thing it can say."""

    def test_idless_reason_message_is_quoted(self):
        ctx = {"reasons": [{"rule": "insufficient_coverage", "verdict": "REVIEW",
                            "message": "only 3 of 40 files analysed", "finding_ids": []}]}
        checks = model_c.build_manual_checks(ctx, BUNDLE)
        self.assertTrue(any("only 3 of 40 files analysed" in c for c in checks))

    def test_idless_reason_without_a_message_still_names_the_rule(self):
        ctx = {"reasons": [{"rule": "no_tools_discovered", "verdict": "REVIEW", "finding_ids": []}]}
        self.assertTrue(any("no_tools_discovered" in c
                            for c in model_c.build_manual_checks(ctx, BUNDLE)))

    def test_skipped_files_are_named(self):
        bundle = dict(BUNDLE, coverage={"tool_discovery": "partial", "notes": [],
                                        "skipped_code": [{"path": "src/big.py", "reason": "too large"}]})
        checks = model_c.build_manual_checks({"reasons": []}, bundle)
        self.assertTrue(any("src/big.py" in c and "too large" in c for c in checks))

    def test_runtime_descriptions_name_the_tool_not_its_id(self):
        bundle = dict(BUNDLE, coverage={"tool_discovery": "full", "notes": [],
                                        "unresolved_descriptions": ["t1"]})
        checks = model_c.build_manual_checks({"reasons": []}, bundle)
        self.assertTrue(any("run_cmd" in c for c in checks), checks)

    def test_unknown_tool_id_falls_back_to_the_id(self):
        bundle = dict(BUNDLE, coverage={"tool_discovery": "full", "notes": [],
                                        "unresolved_descriptions": ["ghost"]})
        self.assertTrue(any("ghost" in c for c in model_c.build_manual_checks({"reasons": []}, bundle)))

    def test_unscorable_findings_are_named(self):
        checks = model_c.build_manual_checks({"reasons": []}, BUNDLE, unscorable=[fid(7)])
        self.assertTrue(any("not sent to this service" in c for c in checks))

    def test_reasons_that_cited_findings_are_not_manual_checks(self):
        """Those are exactly the ones Model C did score, so they need no hand inspection."""
        ctx = {"reasons": [{"rule": "score_threshold", "verdict": "REVIEW",
                            "message": "over threshold", "finding_ids": [fid(1)]}]}
        self.assertEqual(model_c.build_manual_checks(ctx, BUNDLE), [])

    def test_non_review_reasons_are_ignored(self):
        ctx = {"reasons": [{"rule": "x", "verdict": None, "message": "evidence only",
                            "finding_ids": []}]}
        self.assertEqual(model_c.build_manual_checks(ctx, BUNDLE), [])

    def test_deduplicated_and_ordered(self):
        ctx = {"reasons": [{"rule": "a", "verdict": "REVIEW", "message": "same", "finding_ids": []},
                           {"rule": "a", "verdict": "REVIEW", "message": "same", "finding_ids": []}]}
        self.assertEqual(len(model_c.build_manual_checks(ctx, BUNDLE)), 1)

    def test_they_reach_the_rationale(self):
        r = model_c.recommend([], idless_review=True, manual_checks=["src/big.py was not analysed"])
        self.assertIn("check by hand: src/big.py was not analysed", r["rationale"])

    def test_they_do_not_change_the_decision(self):
        """Naming what to inspect is presentation; the rule is unchanged."""
        a = model_c.recommend([pf(1, "reject", 0.01)], idless_review=False)
        b = model_c.recommend([pf(1, "reject", 0.01)], idless_review=False, manual_checks=["x"])
        self.assertEqual(a["decision"], b["decision"])

    def test_service_surfaces_them_end_to_end(self):
        _, _, analyze = serve.make_handlers(model_c.StubScorer())
        bundle = dict(BUNDLE, coverage={"tool_discovery": "partial", "notes": [],
                                        "skipped_code": [{"path": "src/big.py", "reason": "too large"}]})
        ctx = {"verdict": "REVIEW",
               "reasons": [{"rule": "insufficient_coverage", "verdict": "REVIEW",
                            "message": "only 3 of 40 files analysed", "finding_ids": []}],
               "findings": []}
        out = analyze(bundle, ctx)
        self.assertEqual(out["recommendation"]["decision"], "uncertain")
        self.assertIn("src/big.py", out["recommendation"]["rationale"])


class TestConfirmedFindingWithCoverageGap(unittest.TestCase):
    """The case Talha asked to be pinned (handoff/MODEL_C_BRIEF.md, answer 4, 2026-12-03).

    Precedence is reject > uncertain > approve. A confirmed finding at severity >= medium means
    reject even when an id-less REVIEW reason such as insufficient_coverage is also present: the
    coverage gap rules out approve, it does not soften a confirmed finding. The rationale must
    still list the coverage reason, so the reviewer sees both why it was rejected and what was
    never examined.
    """

    def test_decision_is_reject_not_uncertain(self):
        r = model_c.recommend([pf(1, "confirm", 0.93, "medium")], idless_review=True)
        self.assertEqual(r["decision"], "reject")

    def test_high_severity_too(self):
        r = model_c.recommend([pf(1, "confirm", 0.97, "high")], idless_review=True)
        self.assertEqual(r["decision"], "reject")

    def test_rationale_lists_the_coverage_reason_as_well(self):
        r = model_c.recommend([pf(1, "confirm", 0.93, "high")], idless_review=True,
                              manual_checks=["only 3 of 40 files analysed (insufficient_coverage)"])
        self.assertIn("insufficient_coverage", r["rationale"])
        self.assertIn("confirm", r["rationale"])

    def test_only_the_confirmed_finding_is_cited(self):
        r = model_c.recommend([pf(1, "confirm", 0.93, "high"), pf(2, "reject", 0.01)],
                              idless_review=True)
        self.assertEqual(r["cited_finding_ids"], [fid(1)])

    def test_confirmed_low_severity_plus_gap_is_uncertain(self):
        """Severity >= medium is the bar; a confirmed low finding does not reach it."""
        r = model_c.recommend([pf(1, "confirm", 0.93, "low")], idless_review=True)
        self.assertEqual(r["decision"], "uncertain")

    def test_precedence_end_to_end_through_the_service(self):
        _, _, analyze = serve.make_handlers(model_c.StubScorer())
        bundle = dict(BUNDLE, coverage={"tool_discovery": "partial", "notes": [],
                                        "skipped_code": [{"path": "src/big.py", "reason": "too large"}]})
        ctx = {"verdict": "REVIEW",
               "reasons": [{"rule": "score_threshold", "verdict": "REVIEW",
                            "message": "over review threshold", "finding_ids": [fid(1)]},
                           {"rule": "insufficient_coverage", "verdict": "REVIEW",
                            "message": "only 3 of 40 files analysed", "finding_ids": []}],
               # tool_poisoning, explicitly: this test is about the precedence rule, and the
               # `finding` helper defaults to command_injection, which model_c.SUPPORTED_THREATS
               # now answers `uncertain` on whatever it scores. An out-of-scope threat here would
               # make the test pass or fail on the scope guard instead of on precedence. The rule
               # Talha pinned is unchanged -- see TestScope for the guard itself.
               "findings": [finding(1, severity="high", threat="tool_poisoning")]}
        # Force a confirm without depending on the stub's arbitrary probability.
        m = model_c.StubScorer()
        m.score = lambda texts: [0.99] * len(texts)
        _, _, analyze = serve.make_handlers(m)
        out = analyze(bundle, ctx)
        rec = out["recommendation"]
        self.assertEqual(rec["decision"], "reject")
        self.assertEqual(rec["per_finding"][0]["decision"], "confirm")
        self.assertIn("insufficient_coverage", rec["rationale"])
        self.assertIn("src/big.py", rec["rationale"])
        self.assertEqual(out["findings"], [])


class TestScope(unittest.TestCase):
    """v1 answers on tool_poisoning only; every other threat is `uncertain` whatever it scored.

    Not a threshold and not tunable. v1 cannot tell a vulnerable function from the commit that
    fixed it -- pairwise 0.668 out of fold and 0.523 on the locked test for code, against 0.999 on
    tool descriptions, with 88.6% of code pairs within 0.05 of each other. These tests exist so
    that widening the scope has to be deliberate: three of them fail the moment a threat is added
    to SUPPORTED_THREATS, which is the point.
    """

    def test_only_tool_poisoning_is_in_scope(self):
        self.assertEqual(model_c.SUPPORTED_THREATS, frozenset({"tool_poisoning"}))
        self.assertTrue(model_c.in_scope("tool_poisoning"))
        for t in ("command_injection", "code_injection", "path_traversal", "sql_injection",
                  "ssrf", "unsafe_deserialization", "", None, "unknown_threat"):
            self.assertFalse(model_c.in_scope(t), t)

    def test_out_of_scope_is_uncertain_at_any_probability(self):
        for p in (0.0, 0.01, 0.5, 0.9, 0.99, 1.0):
            self.assertEqual(model_c.decide_scoped(p, 0.61, 0.53, "command_injection"),
                             "uncertain", p)

    def test_in_scope_matches_the_threshold_rule_except_that_reject_is_withheld(self):
        """Was an identity assertion against `decide_finding` until confirm-only landed on
        2026-12-05. That identity is exactly what stopped being true, so the test states the
        difference rather than being deleted: confirm and uncertain pass through, reject becomes
        uncertain."""
        for p in (0.0, 0.2, 0.52, 0.53, 0.57, 0.61, 0.99, 1.0):
            bare = model_c.decide_finding(p, 0.61, 0.53)
            scoped = model_c.decide_scoped(p, 0.61, 0.53, "tool_poisoning")
            self.assertEqual(scoped, "uncertain" if bare == "reject" else bare, p)

    def test_parity_still_uses_the_unscoped_rule(self):
        """`decide_finding` must stay scope-free: parity_check.py re-derives Kaggle's decisions
        with it, and those were made before any scope existed."""
        self.assertEqual(model_c.decide_finding(0.99, 0.61, 0.53), "confirm")

    def _run(self, threat, p=0.99, severity="high"):
        m = model_c.StubScorer()
        m.score = lambda texts: [p] * len(texts)
        _, _, analyze = serve.make_handlers(m)
        ctx = {"verdict": "REVIEW",
               "reasons": [{"rule": "score_threshold", "verdict": "REVIEW",
                            "message": "over review threshold", "finding_ids": [fid(1)]}],
               "findings": [finding(1, threat=threat, severity=severity)]}
        return analyze(BUNDLE, ctx)

    def test_a_confident_out_of_scope_finding_cannot_reject_the_server(self):
        """The safety property: without the guard this is a `reject` on a model that scores a
        vulnerability and its own fix the same."""
        out = self._run("command_injection")
        self.assertEqual(out["recommendation"]["per_finding"][0]["decision"], "uncertain")
        self.assertEqual(out["recommendation"]["decision"], "uncertain")
        self.assertEqual(out["findings"], [])

    def test_the_same_finding_in_scope_does_reject(self):
        """Same probability, same severity, in-scope threat: the guard is what differs, not the
        decision rule."""
        out = self._run("tool_poisoning")
        self.assertEqual(out["recommendation"]["per_finding"][0]["decision"], "confirm")
        self.assertEqual(out["recommendation"]["decision"], "reject")

    def test_an_out_of_scope_finding_cannot_approve_the_server_either(self):
        out = self._run("command_injection", p=0.0)
        self.assertEqual(out["recommendation"]["per_finding"][0]["decision"], "uncertain")
        self.assertNotEqual(out["recommendation"]["decision"], "approve")

    def test_the_probability_is_still_reported(self):
        """Declining to act on a score is not a reason to hide it: the advisory has to stay
        auditable, so a reviewer can see both what the model thought and that it was not trusted."""
        out = self._run("command_injection")
        self.assertAlmostEqual(out["recommendation"]["per_finding"][0]["p"], 0.99)

    def test_the_note_names_the_threat_rather_than_just_counting(self):
        out = self._run("command_injection")
        note = " ".join(out["coverage"]["notes"])
        self.assertIn("command_injection", note)
        self.assertIn("validated scope", note)

    def test_an_in_scope_finding_produces_no_scope_note(self):
        out = self._run("tool_poisoning")
        self.assertNotIn("validated scope", " ".join(out["coverage"]["notes"]))

    def test_health_advertises_the_scope_and_what_was_trained(self):
        _, health, _ = serve.make_handlers(model_c.StubScorer())
        h = health()
        self.assertEqual(h["threats"], ["tool_poisoning"])
        self.assertIn("tool_poisoning", h["scope_note"])
        # The full trained list stays visible: the model card has to be able to say what it saw.
        self.assertIn("command_injection", h["trained_threats"])


class TestConfirmOnly(unittest.TestCase):
    """Confirm-only mode (2026-12-05): v1 may confirm a finding or escalate it, never clear it.

    Why it exists, in one line: of 24 novel injections appended to real clean descriptions only 9
    confirmed and the other 15 were *rejected* rather than escalated (RESULTS section 4.3), and
    `recommend()` advises `approve` when every finding that drove REVIEW was rejected. Composed,
    that could have told an admin a genuinely poisoned server was safe to install.
    """

    def _run(self, threat="tool_poisoning", p=0.0, severity="medium"):
        m = model_c.StubScorer()
        m.score = lambda texts: [p] * len(texts)
        _, _, analyze = serve.make_handlers(m)
        ctx = {"verdict": "REVIEW",
               "reasons": [{"rule": "score_threshold", "verdict": "REVIEW",
                            "message": "over review threshold", "finding_ids": [fid(1)]}],
               "findings": [finding(1, threat=threat, severity=severity)]}
        return analyze(BUNDLE, ctx)

    def test_no_probability_in_scope_can_produce_a_reject(self):
        for p in (0.0, 0.001, 0.1, 0.3, 0.5255, 0.53, 0.6, 0.6109, 0.99, 1.0):
            self.assertNotEqual(model_c.decide_scoped(p, 0.6109, 0.5255, "tool_poisoning"),
                                "reject", p)

    def test_a_confidently_clean_finding_is_uncertain_not_rejected(self):
        out = self._run(p=0.0)
        self.assertEqual(out["recommendation"]["per_finding"][0]["decision"], "uncertain")

    def test_the_server_advice_can_never_be_approve(self):
        """The property that actually matters: nothing the model can score produces `approve`."""
        for p in (0.0, 0.01, 0.2, 0.5, 0.52, 0.9, 1.0):
            out = self._run(p=p)
            self.assertNotEqual(out["recommendation"]["decision"], "approve", p)

    def test_confirm_is_untouched(self):
        """Only the clearing half is withheld. A confirmed serious finding still rejects the
        server, so the 0.992 confirm precision on tool_poisoning is still doing work."""
        out = self._run(p=0.99, severity="high")
        self.assertEqual(out["recommendation"]["per_finding"][0]["decision"], "confirm")
        self.assertEqual(out["recommendation"]["decision"], "reject")

    def test_the_probability_is_still_reported(self):
        """Withholding the decision is not a reason to hide the score; the advisory stays
        auditable."""
        out = self._run(p=0.0123)
        self.assertAlmostEqual(out["recommendation"]["per_finding"][0]["p"], 0.0123)

    def test_the_pure_rule_still_knows_how_to_approve(self):
        """`recommend()` is FINAL1_PLAN section 3's rule and is deliberately left whole: fed
        rejects directly it still returns `approve`. v2 re-enables rejects by changing
        `decide_scoped`, not by rewriting the rule."""
        r = model_c.recommend([pf(1, "reject"), pf(2, "reject")], idless_review=False)
        self.assertEqual(r["decision"], "approve")

    def test_decide_finding_can_still_reject(self):
        """Regression guard for where confirm-only was implemented. It is in `decide_scoped`, not
        `decide_finding`, because `parity_check.py` re-derives the training run's decisions with
        `decide_finding` to catch a drift across t_r, and `self_test()` asserts a clean description
        scores below t_r. Folding it in lower down would leave both passing while checking nothing
        on the reject side."""
        self.assertEqual(model_c.decide_finding(0.0, 0.6109, 0.5255), "reject")


class TestScopeIsEarned(unittest.TestCase):
    """The release gate: `SUPPORTED_THREATS` must match the measured pairwise evidence.

    Before this, `pairwise_check.py` wrote a report a human read and `SUPPORTED_THREATS` was a
    hand-edited frozenset. Nothing connected them, so the scope could have been widened by someone
    who had not looked -- or who had looked at the pooled numbers, which say 0.941 overall while
    code says 0.523.

    The three bars, and why each is needed:

      ranks the bug above its own fix  >= 0.90   the task itself, held constant within a pair
      share scoring within 0.05        <= 0.20   indifference. On v1's code this was 0.886: the
                                                 model barely distinguishes the two halves at all,
                                                 and that says so more directly than the accuracy,
                                                 which could come out lucky
      pairs                            >= 100    `sql_injection` has 11 out-of-fold pairs and one
                                                 locked positive. Without this bar a slice could
                                                 pass on noise

    **Measured out of fold, never on the locked test.** The locked test is scored once, and
    choosing a scope is a decision -- using it here would be exactly the thing the brief forbids,
    and would also make the `locked, code` 0.523 figure unquotable. `out_of_fold` has 455 code
    pairs against the locked test's 88, so it is the better measurement anyway.
    """

    RANKS_MIN = 0.90
    WITHIN_MAX = 0.20
    PAIRS_MIN = 100
    REPORT = (Path(__file__).resolve().parents[2]
              / "training" / "model_c" / "pairwise_report.json")

    def setUp(self):
        if not self.REPORT.is_file():
            self.skipTest("pairwise_report.json not found; run training/model_c/pairwise_check.py")
        self.by_threat = json.loads(self.REPORT.read_text(encoding="utf-8"))["out_of_fold"]["by_threat"]

    def _passes(self, m):
        return (m["ranks_vuln_above_fix"] >= self.RANKS_MIN
                and m["share_within_0_05"] <= self.WITHIN_MAX
                and m["pairs"] >= self.PAIRS_MIN)

    def test_every_threat_in_scope_has_earned_it(self):
        for threat in sorted(model_c.SUPPORTED_THREATS):
            with self.subTest(threat=threat):
                self.assertIn(threat, self.by_threat,
                              "%s is in SUPPORTED_THREATS but has no pairwise measurement" % threat)
                m = self.by_threat[threat]
                self.assertGreaterEqual(m["ranks_vuln_above_fix"], self.RANKS_MIN)
                self.assertLessEqual(m["share_within_0_05"], self.WITHIN_MAX)
                self.assertGreaterEqual(m["pairs"], self.PAIRS_MIN)

    def test_no_threat_outside_the_scope_quietly_qualifies(self):
        """The other direction. If a threat clears all three bars it should either be in scope or
        the reason it is not should be written down -- not left for a reader to notice."""
        qualified = {t for t, m in self.by_threat.items() if self._passes(m)}
        self.assertEqual(qualified, set(model_c.SUPPORTED_THREATS),
                         "the measured evidence and the declared scope disagree; widen "
                         "SUPPORTED_THREATS, or record in MODEL_CARD.md why a qualifying threat is "
                         "still withheld")

    def test_the_gate_does_not_read_the_locked_test(self):
        """Pins where the numbers come from. The locked test is scored once and choosing a scope is
        a decision, so this gate must be blind to it."""
        full = json.loads(self.REPORT.read_text(encoding="utf-8"))
        self.assertIn("locked_test_locked", full, "report shape changed; re-check this gate")
        self.assertIsNot(self.by_threat, full["locked_test_locked"]["by_threat"])
        # tool_poisoning is 1.000 on the locked test and 0.9993 out of fold: if the gate were
        # silently reading the locked split this would not notice, so assert the actual value.
        self.assertAlmostEqual(self.by_threat["tool_poisoning"]["ranks_vuln_above_fix"], 0.9993,
                               places=4)

    def test_the_code_threats_are_measurably_short_of_the_bar(self):
        """Not a tautology: records *by how much*, so a future reader can see the gate is not set
        just below whatever v1 happened to achieve."""
        for threat in ("code_injection", "command_injection", "path_traversal", "ssrf"):
            with self.subTest(threat=threat):
                m = self.by_threat[threat]
                self.assertFalse(self._passes(m))
                self.assertLess(m["ranks_vuln_above_fix"], 0.80)
                self.assertGreater(m["share_within_0_05"], 0.80)


if __name__ == "__main__":
    unittest.main()
