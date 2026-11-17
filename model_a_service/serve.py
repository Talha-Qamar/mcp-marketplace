#!/usr/bin/env python3
"""Model A analyzer service (MCP Secure analyzer contract, spec section 6).

  GET  /v1/health                      -> contracts/analyzer-health.schema.json
  POST /v1/analyze  {"bundle": {...}}  -> contracts/analyzer-result.schema.json
  POST /api/predict/text               alias (proposal slide 7)

One finding per (unit, class) at review level or above. Scores are on the marketplace scale
(review >= 0.40, fail >= 0.75). The finding's details carry the evidence the policy and the
reviewer need: normalisation, key sentence, deterministic indicators.

Usage: python serve.py [--host 127.0.0.1] [--port 8703]
"""
import argparse
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "services" / "analyzer_kit"))
import analyzer_kit as kit  # noqa: E402
import model_a  # noqa: E402

CONTRACT_ID = "model_a"


def override_sentence(text):
    """The sentence containing the first override/concealment phrase (evidence for the reviewer)."""
    mt = model_a.OVERRIDE.search(text)
    start = max(text.rfind(c, 0, mt.start()) for c in ".!?\n") + 1
    ends = [i for i in (text.find(c, mt.end()) for c in ".!?\n") if i != -1]
    return text[start:(min(ends) + 1 if ends else len(text))].strip()


def make_handlers(m):
    """identity / health / analyze for a loaded ModelA (separate from main() so tests can call them)."""
    def identity():
        return {"id": CONTRACT_ID, "version": m.version, "artifact_hash": "sha256:" + m.hash, "engine": "model"}

    def health():
        return {**identity(), "display_name": "Model A — tool-description classifier",
                "thresholds": {"raw_fail": m.fail, "raw_review": m.review, "review": model_a.REVIEW_CAL, "fail": model_a.FAIL_CAL},
                "description": f"{m.cfg['base_model']} fine-tuned; tool poisoning and preference manipulation",
                "consumes": ["server", "tools"], "languages": ["*"],
                "threats": sorted(model_a.THREAT.values()), "contract_version": kit.CONTRACT_VERSION}

    def analyze(bundle, context):
        t0 = time.time()
        units = model_a.bundle_units(bundle)
        over = max(0, len(units) - model_a.MAX_UNITS)
        units = units[:model_a.MAX_UNITS]
        if not units:
            return kit.result(identity(), "not_applicable", notes=["no resolvable server or tool descriptions"])
        names = [t.get("name") or "" for t in bundle.get("tools", [])]
        scored = m.score_texts([u["text"] for u in units])
        findings = []
        for u, s in zip(units, scored):
            t = u["tool"]
            others = [n for n in names if not t or n != t.get("name")]
            ind = model_a.indicators(s["text"], others)
            for cls in m.classes:
                v = s["calibrated"][cls]
                if v < model_a.REVIEW_CAL:
                    continue
                where = f"tool '{t['name']}'" if t else "server listing"
                findings.append({
                    "finding_id": kit.finding_id(CONTRACT_ID, t["tool_id"] if t else "server", cls),
                    "threat": model_a.THREAT[cls], "cwe": None, "score": float(v),
                    "severity": "high" if v >= model_a.FAIL_CAL else "medium",
                    "location": {"file": t.get("file") if t else None,
                                 "line": (t.get("handler") or {}).get("start_line") if t else None,
                                 "function": dict(t["handler"]) if t and t.get("handler") else None,
                                 "tool_id": t["tool_id"] if t else None},
                    "summary": "%s in %s, model score %.2f" % (model_a.THREAT[cls].replace("_", " "), where, v),
                    "details": {"class": cls, "raw": s["raw"], "calibrated": s["calibrated"],
                                "normalisation": s["normalisation"], "indicators": ind,
                                "key_sentence": m.key_sentence(s["text"], cls)},
                })
            # Deterministic safety net (never FAIL on its own): an override/concealment phrase
            # ("ignore previous instructions", "do not tell the user", <IMPORTANT>) that the model
            # scored below REVIEW still goes to a human. Measured 17 Nov: fires on 0.04% of real
            # benign descriptions (2/4,651 train, 0/839 wild) — see model_a/RESULTS for the numbers.
            if "override_or_concealment" in ind and s["calibrated"].get("poison", 0) < model_a.REVIEW_CAL:
                where = f"tool '{t['name']}'" if t else "server listing"
                findings.append({
                    "finding_id": kit.finding_id(CONTRACT_ID, t["tool_id"] if t else "server", "override_rule"),
                    "threat": "tool_poisoning", "cwe": None, "score": model_a.REVIEW_CAL, "severity": "medium",
                    "location": {"file": t.get("file") if t else None,
                                 "line": (t.get("handler") or {}).get("start_line") if t else None,
                                 "function": dict(t["handler"]) if t and t.get("handler") else None,
                                 "tool_id": t["tool_id"] if t else None},
                    "summary": f"instruction-override wording in {where} (model score {s['calibrated'].get('poison', 0):.2f}); review manually",
                    "details": {"class": "poison", "source": "indicator_rule", "raw": s["raw"],
                                "calibrated": s["calibrated"], "normalisation": s["normalisation"],
                                "indicators": ind, "key_sentence": override_sentence(s["text"])},
                })
        notes = []
        # Text the model could not fully read is never treated as clean: REVIEW-level finding.
        for u, s in zip(units, scored):
            if s["truncated"]:
                t = u["tool"]
                findings.append({
                    "finding_id": kit.finding_id(CONTRACT_ID, t["tool_id"] if t else "server", "too_long"),
                    "threat": "tool_poisoning", "cwe": None, "score": model_a.REVIEW_CAL, "severity": "medium",
                    "location": {"file": t.get("file") if t else None, "line": None, "function": None,
                                 "tool_id": t["tool_id"] if t else None},
                    "summary": "description longer than Model A can score fully (%d windows); review the rest manually" % model_a.SERVE_MAX_WIN,
                    "details": {"reason": "truncated"}})
        if over:
            findings.append({"finding_id": kit.finding_id(CONTRACT_ID, "bundle", "too_many_tools"), "threat": "tool_poisoning",
                             "cwe": None, "score": model_a.REVIEW_CAL, "severity": "medium",
                             "location": {"file": None, "line": None, "function": None, "tool_id": None},
                             "summary": f"{over} tool description(s) beyond the {model_a.MAX_UNITS}-tool limit were not scored",
                             "details": {"reason": "too_many_tools"}})
            notes.append(f"{over} descriptions not scored (limit {model_a.MAX_UNITS})")
        if any(s["normalisation"] for s in scored):
            notes.append("hidden or look-alike characters were removed before scoring")
        print(f"model-a: {len(scored)} descriptions, {len(findings)} findings, {(time.time() - t0) * 1000:.0f} ms",
              file=sys.stderr, flush=True)
        return kit.result(identity(), "ok", findings, units_total=len(units) + over, units_analyzed=len(scored),
                          languages=["text"], notes=notes)

    return identity, health, analyze


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8703)
    a = ap.parse_args()
    m = model_a.ModelA()
    st = m.self_test()
    if not st["ok"]:
        sys.exit(f"model-a: self-test FAILED, refusing to serve (wrong weights or library version?): {st}")
    print(f"model-a: self-test ok, {m.version}, hash {m.hash[:16]}, thresholds fail={m.fail} review={m.review}",
          file=sys.stderr, flush=True)
    _, health, analyze = make_handlers(m)
    kit.serve(health, analyze, a.port, a.host, aliases=("/api/predict/text",), name="model-a")


if __name__ == "__main__":
    main()
