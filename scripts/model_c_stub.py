#!/usr/bin/env python3
"""MCP Secure: Model C stub (integration only, not the real model).

usage: python3 scripts/model_c_stub.py [--port 8704] [--decision confirm|reject|uncertain]

Stands in for Mustafa's Model C service (model_c_service/, port 8704) until
its weights land, so the triage slot, the launcher recipe, the UI card and the
"Model C never changes the verdict" tests can be built and run now. It follows
the analyzer contract and the response shape fixed in handoff/MODEL_C_BRIEF.md:

    recommendation = { decision, rationale, cited_finding_ids, per_finding[] }

It does not look at the code or the text. Every finding that drove the REVIEW
gets the same fixed per-finding decision (--decision, or MODEL_C_STUB_DECISION,
default "uncertain"); the overall decision then follows the brief's rule:
  reject    if a driving finding is confirmed at severity >= medium
  approve   only if every driving finding is rejected
  uncertain otherwise, including REVIEWs with no finding ids
/v1/health says engine "heuristic", version "stub-1", so a scan record (and the
UI) can always tell the stub from the real model.
"""

import argparse
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "services", "analyzer_kit"))
import analyzer_kit as kit  # noqa: E402

DECISIONS = ("confirm", "reject", "uncertain")
P = {"confirm": 0.9, "reject": 0.1, "uncertain": 0.5}

with open(os.path.abspath(__file__), "rb") as fh:
    ARTIFACT_HASH = kit.sha256_prefixed(fh.read())

FIXED = os.environ.get("MODEL_C_STUB_DECISION", "uncertain")


def health():
    return {
        "id": "model_c",
        "display_name": "Model C stub (fixed answers, integration tests only)",
        "description": "Stand-in for the Model C verification model. Same contract, fixed per-finding decision.",
        "version": "stub-1",
        "artifact_hash": ARTIFACT_HASH,
        "engine": "heuristic",
        "consumes": ["findings"],
        "languages": [],
        "threats": [],
        "contract_version": kit.CONTRACT_VERSION,
    }


def recommend(context):
    by_id = {f.get("finding_id"): f for f in context.get("findings") or []}
    driving = []
    for reason in context.get("reasons") or []:
        if reason.get("verdict") != "REVIEW":
            continue
        for fid in reason.get("finding_ids") or []:
            if fid not in driving:
                driving.append(fid)
    driving.sort()

    per_finding = []
    for fid in driving:
        f = by_id.get(fid, {})
        per_finding.append({"finding_id": fid, "slot": f.get("slot"), "threat": f.get("threat"),
                            "decision": FIXED, "p": P[FIXED]})

    confirmed_serious = any(pf["decision"] == "confirm" and by_id.get(pf["finding_id"], {}).get("severity") in ("medium", "high")
                            for pf in per_finding)
    if confirmed_serious:
        decision = "reject"
    elif per_finding and all(pf["decision"] == "reject" for pf in per_finding):
        decision = "approve"
    else:
        decision = "uncertain"

    lines = ["STUB (fixed answers, not the trained model): %s" % decision]
    if not per_finding:
        lines.append("no finding drove the REVIEW (coverage or availability), so nothing to verify")
    for pf in per_finding:
        lines.append("%s %s/%s: %s p=%.2f" % (pf["finding_id"][:19], pf["slot"], pf["threat"], pf["decision"], pf["p"]))
    return {"decision": decision, "rationale": "\n".join(lines), "cited_finding_ids": driving, "per_finding": per_finding}


def analyze(bundle, context):
    h = health()
    identity = {k: h[k] for k in ("id", "version", "artifact_hash", "engine")}
    rec = recommend(context or {})
    out = kit.result(identity, "ok", units_total=len(rec["per_finding"]), units_analyzed=len(rec["per_finding"]),
                     notes=["stub: fixed per-finding decision '%s'" % FIXED])
    out["recommendation"] = rec
    return out


def main():
    global FIXED
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8704)
    ap.add_argument("--decision", choices=DECISIONS, default=None)
    a = ap.parse_args()
    FIXED = a.decision or FIXED
    if FIXED not in DECISIONS:
        sys.exit("MODEL_C_STUB_DECISION must be one of %s" % ", ".join(DECISIONS))
    kit.serve(health, analyze, a.port, host=a.host, name="model_c_stub")


if __name__ == "__main__":
    main()
