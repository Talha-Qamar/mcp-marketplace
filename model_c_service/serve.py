#!/usr/bin/env python3
"""Model C analyzer service (MCP Secure analyzer contract, spec section 6).

  GET  /v1/health                                    -> contracts/analyzer-health.schema.json
  POST /v1/analyze  {"bundle": {...}, "context": {}} -> contracts/analyzer-result.schema.json

The triage slot. The orchestrator calls this only once the policy has already returned REVIEW
(config/analyzers.json: stage "triage", when "REVIEW"), passing

  context = { verdict, reasons: [{rule, verdict, message, finding_ids}],
              findings: [{slot, ...finding}] }

and stores the answer in the scan record beside the verdict (src/mcpsecure/engine.js). It is
advisory: `findings` is always `[]` so no policy rule can act on it, and the verdict is identical
whether this service is up, down or absent (test/pipeline.test.js, FR-5.8).

Usage: python serve.py [--host 127.0.0.1] [--port 8704]
       MODEL_C_STUB=1 python serve.py      # stand-in scorer, for use before the weights exist
"""
import argparse
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "services" / "analyzer_kit"))
import analyzer_kit as kit  # noqa: E402
import model_c  # noqa: E402
import textprep  # noqa: E402

CONTRACT_ID = "model_c"
STUB_NOTE = ("SCORER IS A STAND-IN, NOT A TRAINED MODEL: probabilities are deterministic but "
             "meaningless. Do not quote this run in a report.")


def make_handlers(m):
    """identity / health / analyze for a loaded scorer (separate from main() so tests can call them)."""
    is_stub = isinstance(m, model_c.StubScorer)

    def identity():
        return {"id": CONTRACT_ID, "version": m.version, "artifact_hash": "sha256:" + m.hash,
                "engine": m.engine}

    def health():
        return {**identity(),
                "display_name": "Model C - verification model (advisory)",
                "description": ("%s fine-tuned; verifies findings the other analyzers raised. "
                                "Advisory only: never changes a verdict." % m.cfg["backbone"]),
                "thresholds": {"confirm": m.cfg["t_c"], "reject": m.cfg["t_r"],
                               "temperature": m.cfg["temperature"]},
                "consumes": ["server", "tools", "files", "findings"],
                # `languages` stays as it is: the service still reads and windows code, it simply
                # declines to judge it. `threats` is the scope it will actually answer on.
                "languages": ["python", "typescript", "javascript", "text"],
                "threats": sorted(model_c.SUPPORTED_THREATS),
                "trained_threats": sorted(m.cfg["threats"]),
                "scope_note": ("v1 answers on %s only; any other threat is reported uncertain "
                               "whatever it scores. training/model_c/RESULTS_model_c_v1.md "
                               "section 8." % ", ".join(sorted(model_c.SUPPORTED_THREATS))),
                # Confirm-only: advertised so the admin UI can say that this analyzer is not able
                # to clear a server, rather than leaving an operator to infer it from never seeing
                # an `approve`. RESULTS_model_c_v1.md section 9.1.
                "decisions": [model_c.CONFIRM, model_c.UNCERTAIN],
                "server_decisions": [model_c.SERVER_REJECT, model_c.SERVER_UNCERTAIN],
                "confirm_only_note": ("v1 confirms a finding or escalates it; it never clears one, "
                                      "so this analyzer can never advise approve. It caught 37.5% "
                                      "of unseen injections in evaluation, and clearing on that "
                                      "basis could have cleared real poisoning."),
                "contract_version": kit.CONTRACT_VERSION}

    def analyze(bundle, context):
        t0 = time.time()
        notes = [STUB_NOTE] if is_stub else []
        reasons = (context or {}).get("reasons")
        if not reasons:
            # No triage context: nothing was asked. Not an error -- the slot is simply not in play.
            return kit.result(identity(), "not_applicable",
                              notes=notes + ["no policy reasons in context; nothing to triage"])

        findings, idless, unscorable, dropped = model_c.select_findings(context)
        built = [textprep.build_input(f, bundle) for f in findings]
        probs = m.score([b["text"] for b in built])

        per_finding = []
        for f, b, p in zip(findings, built, probs):
            per_finding.append({
                "finding_id": f["finding_id"],
                "slot": f.get("slot") or "",
                "threat": f.get("threat") or b["threat"],
                "severity": f.get("severity"),   # from the policy's finding, never from the input
                # Scoped, not bare: an out-of-scope threat is uncertain whatever it scored. The
                # probability is still reported, because hiding it would make the advisory
                # unauditable -- a reviewer can see what the model thought and that it was not
                # trusted to act on it.
                "decision": model_c.decide_scoped(p, m.cfg["t_c"], m.cfg["t_r"],
                                                  f.get("threat") or b["threat"]),
                "p": p,
            })
        out_of_scope = [f for f in per_finding if not model_c.in_scope(f["threat"])]
        # Findings confirm-only withheld a rejection on. The probability is already reported per
        # finding, so this adds no information -- it makes what is there legible, and says in the
        # same breath why the low score is not a clearance. Counted, not listed as "probably fine".
        withheld = [f for f in per_finding
                    if model_c.in_scope(f["threat"]) and f["p"] <= m.cfg["t_r"]]

        rec = model_c.recommend(per_finding, idless_review=idless, unscorable=unscorable,
                                version=m.version,
                                manual_checks=model_c.build_manual_checks(context, bundle, unscorable))
        if is_stub:
            rec["rationale"] = STUB_NOTE + "\n" + rec["rationale"]

        for b in built:
            notes.extend(b["notes"])
        if unscorable:
            notes.append("%d finding id(s) that drove REVIEW were not in context.findings" % len(unscorable))
        if dropped:
            notes.append("%d finding(s) beyond the %d-finding limit were not scored"
                         % (dropped, model_c.MAX_FINDINGS))
        if idless:
            notes.append("a REVIEW reason carried no finding ids; it cannot be verified")
        if withheld:
            notes.append("%d finding(s) scored at or below the reject threshold (%.4f) but are "
                         "reported uncertain, not cleared: v1 runs in confirm-only mode because it "
                         "confirmed only 37.5%% of unseen injections in evaluation, and a low score "
                         "is therefore not evidence a finding is a false positive. See "
                         "training/model_c/RESULTS_model_c_v1.md section 9.1."
                         % (len(withheld), m.cfg["t_r"]))
        if out_of_scope:
            # Named threats, not just a count: a reviewer reading "3 findings uncertain" would
            # reasonably read it as a hesitant model, when the truth is that this model was never
            # validated on those threats and is declining rather than hesitating.
            notes.append("%d finding(s) are outside this model's validated scope (%s) and are "
                         "reported uncertain whatever they scored: %s. See "
                         "training/model_c/RESULTS_model_c_v1.md section 8."
                         % (len(out_of_scope), ", ".join(sorted(model_c.SUPPORTED_THREATS)),
                            ", ".join(sorted({f["threat"] for f in out_of_scope}))))

        out = kit.result(identity(), "partial" if (unscorable or dropped) else "ok",
                         findings=[],   # advisory: never a finding (FR-5.8)
                         units_total=len(findings) + len(unscorable) + dropped,
                         units_analyzed=len(findings),
                         languages=sorted({b["kind"] for b in built}),
                         notes=sorted(set(notes)))
        out["recommendation"] = rec
        print("model-c: %d finding(s) scored, decision %s, %.0f ms"
              % (len(findings), rec["decision"], (time.time() - t0) * 1000),
              file=sys.stderr, flush=True)
        return out

    return identity, health, analyze


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8704)
    a = ap.parse_args()
    m = model_c.load_scorer()
    st = m.self_test()
    if not st["ok"]:
        sys.exit("model-c: self-test FAILED, refusing to serve "
                 "(wrong weights or library version?): %s" % st)
    if isinstance(m, model_c.StubScorer):
        print("model-c: *** " + STUB_NOTE + " ***", file=sys.stderr, flush=True)
    print("model-c: self-test ok, %s, hash %s, confirm>=%.2f reject<=%.2f"
          % (m.version, m.hash[:16], m.cfg["t_c"], m.cfg["t_r"]), file=sys.stderr, flush=True)
    _, health, analyze = make_handlers(m)
    kit.serve(health, analyze, a.port, a.host, name="model-c")


if __name__ == "__main__":
    main()
