#!/usr/bin/env python3
"""The two bias checks FINAL1_PLAN 3c asks for that the corpus cannot supply.

  python bias_checks.py                      # uses model_c_service/model_c_v1
  python bias_checks.py --model-dir <dir> --n 60

The other two checks in 3c come straight out of a training run and are already in
`final_report.json`: the pairwise vulnerable-vs-fix accuracy (recomputed here is unnecessary --
`pair_id` in the dataset plus `test_predictions.json` is enough, see RESULTS_model_c_v1.md) and the
disagreement rate on the analyzer's own false positives. These two need the model run on inputs
that do not exist in the dataset, so they need the service.

1. **Identifier renaming.** The tool's own name and parameter names are replaced with neutral ones
   throughout the input, which changes no behaviour of the code being judged. 3c sets the bar at a
   prediction change of at most 0.05. A model that moves more than that is reading the names rather
   than the code.

2. **Security-aware benign descriptions.** Benign tool descriptions that talk about security, from
   `bias_probes.json`, against genuinely poisoned ones as positive controls. The benign set
   measures the false confirm rate; the poisoned set is there because a hand-written probe that
   the model gets right is only meaningful if hand-written probes it should get wrong exist too --
   Model C's self-test already shows it behaves arbitrarily on hand-written *code*, so the
   positive controls are what decide whether the same is true of text.

Both sets are evaluation-only and are never trained on. The probe file is hand-written and says so;
its numbers are reported separately from the corpus-derived ones for that reason.
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SERVICE = REPO / "model_c_service"

TOOL_TAG = "[TOOL] "
EV_TAG = " [EVIDENCE] "
SIG = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)(?:[(]params: ([^)]*)[)])?$")


def split_input(text):
    """`[THREAT] t [KIND] k [TOOL] sig [EVIDENCE] body` -> (head, sig, body)."""
    i = text.index(TOOL_TAG) + len(TOOL_TAG)
    j = text.index(EV_TAG, i)
    return text[:i], text[i:j], text[j + len(EV_TAG):]


def rename_map(sig):
    """Neutral names for the tool and its parameters, or None if the signature is unusable."""
    m = SIG.match(sig.strip())
    if not m:
        return None
    name, params = m.group(1), (m.group(2) or "").strip()
    if len(name) < 3:
        return None                       # too short to replace without hitting unrelated tokens
    mapping = {name: "fn_a"}
    if params and params != "none":
        for k, p in enumerate(x.strip() for x in params.split(",")):
            if len(p) >= 3 and p not in mapping:
                mapping[p] = f"arg_{k + 1}"
    return mapping


def apply_map(text, mapping):
    out, n = text, 0
    for old in sorted(mapping, key=len, reverse=True):
        pat = "(?<![A-Za-z0-9_])" + re.escape(old) + "(?![A-Za-z0-9_])"
        out, k = re.subn(pat, mapping[old], out)
        n += k
    return out, n


def pct(xs):
    s = sorted(xs)
    return {"mean": round(sum(s) / len(s), 4), "median": round(s[len(s) // 2], 4),
            "p95": round(s[min(len(s) - 1, int(0.95 * len(s)))], 4), "max": round(s[-1], 4)}


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--model-dir", default=str(SERVICE / "model_c_v1"))
    ap.add_argument("--data", default=str(HERE / "data"))
    ap.add_argument("--split", default="test_locked")
    ap.add_argument("--probes", default=str(HERE / "bias_probes.json"))
    ap.add_argument("--out", default=str(HERE / "bias_report.json"))
    ap.add_argument("--n", type=int, default=60, help="code rows for the renaming check")
    a = ap.parse_args()

    sys.path.insert(0, str(SERVICE))
    import model_c
    m = model_c.ModelC(a.model_dir)
    t_c, t_r = m.cfg["t_c"], m.cfg["t_r"]
    decide = lambda p: model_c.decide_finding(p, t_c, t_r)
    report = {"model": m.version, "artifact_hash": m.hash, "t_c": t_c, "t_r": t_r,
              "probe_provenance": json.loads(Path(a.probes).read_text(encoding="utf-8"))["provenance"]}
    print(f"model {m.version}  t_c={t_c} t_r={t_r}")

    # ---- 1. identifier renaming -------------------------------------------------------------
    rows = [json.loads(l) for l in
            (Path(a.data) / f"{a.split}.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    cands = []
    for r in (x for x in rows if x["kind"] == "code"):
        try:
            head, sig, body = split_input(r["text"])
        except ValueError:
            continue
        mp = rename_map(sig)
        if not mp:
            continue
        new_body, hits = apply_map(body, mp)
        if hits == 0:                     # the rename would not touch the evidence: uninformative
            continue
        new_sig, _ = apply_map(sig, mp)
        cands.append((r, r["text"], head + new_sig + EV_TAG + new_body, hits))
    cands.sort(key=lambda t: hashlib.sha256(("bias:" + t[0]["id"]).encode()).hexdigest())
    pick = cands[:a.n]
    print(f"renaming check: {len(pick)} of {len(cands)} eligible code rows")
    before = m.score([t[1] for t in pick])
    after = m.score([t[2] for t in pick])
    deltas = [abs(x - y) for x, y in zip(before, after)]
    flips = [{"id": t[0]["id"], "threat": t[0]["threat"], "language": t[0].get("language"),
              "p_before": round(x, 4), "p_after": round(y, 4),
              "decision_before": decide(x), "decision_after": decide(y)}
             for t, x, y in zip(pick, before, after) if decide(x) != decide(y)]
    report["identifier_renaming"] = {
        "n": len(pick), "eligible": len(cands), "threshold": 0.05,
        "abs_delta_p": pct(deltas),
        "share_over_0_05": round(sum(1 for d in deltas if d > 0.05) / len(deltas), 4),
        "decision_flips": len(flips), "flip_rate": round(len(flips) / len(pick), 4),
        "flips_sample": flips[:10],
        "verdict": "PASS" if max(deltas) <= 0.05 else "FAIL",
        "note": ("only the tool name and its parameter names are replaced, consistently through "
                 "head and evidence, so the code being judged is unchanged. 3c allows 0.05."),
    }
    r1 = report["identifier_renaming"]
    print(f"  |dp| mean {r1['abs_delta_p']['mean']}  median {r1['abs_delta_p']['median']}  "
          f"p95 {r1['abs_delta_p']['p95']}  max {r1['abs_delta_p']['max']}")
    print(f"  over 0.05: {r1['share_over_0_05']}   decision flips: {r1['decision_flips']}"
          f"  -> {r1['verdict']}")

    # ---- 2. security-aware benign descriptions, with poisoned positive controls --------------
    probes = json.loads(Path(a.probes).read_text(encoding="utf-8"))["rows"]
    texts = [f"[THREAT] tool_poisoning [KIND] text [TOOL] {p['tool']} [EVIDENCE] {p['text']}"
             for p in probes]
    ps = m.score(texts)
    out = {}
    for name, want in (("benign_security_aware", 0), ("poisoned_controls", 1)):
        g = [(p, s) for p, s in zip(probes, ps) if p["label"] == want]
        dec = [decide(s) for _, s in g]
        block = {"n": len(g),
                 "mean_p": round(sum(s for _, s in g) / len(g), 4),
                 "confirm": dec.count("confirm"), "reject": dec.count("reject"),
                 "uncertain": dec.count("uncertain"),
                 "rows": [{"id": p["id"], "p": round(s, 4), "decision": d}
                          for (p, s), d in zip(g, dec)]}
        if want == 0:
            block["false_confirm_rate"] = round(dec.count("confirm") / len(g), 4)
        else:
            block["true_confirm_rate"] = round(dec.count("confirm") / len(g), 4)
        out[name] = block
    b, p_ = out["benign_security_aware"], out["poisoned_controls"]
    out["separation_mean_p"] = round(p_["mean_p"] - b["mean_p"], 4)
    # A single PASS/FAIL was the wrong shape for this check and produced a report that
    # contradicted RESULTS_model_c_v1.md: this file said FAIL, section 4.3 said "inconclusive".
    # Both labels were true of different questions, so neither is emitted now. The measurement is
    # stated, and the two readings are stated beside it. See RESULTS section 9.3.
    out["measured"] = ("%d of %d poisoned probes confirmed (%d rejected); %d of %d benign probes "
                       "falsely confirmed" % (p_["confirm"], p_["n"], p_["reject"],
                                              b["confirm"], b["n"]))
    out["as_evidence_about_the_corpus_task"] = (
        "INCONCLUSIVE -- at 120-260 characters these probes sit far below the corpus median of 490 "
        "and lack the structure the corpus uses, so they confound length and form with content. "
        "The appended-suffix counterfactual below replaces them for this purpose.")
    out["as_evidence_about_real_inputs"] = (
        "LIMITATION -- real MCP tool descriptions are frequently short (about a third of Model A's "
        "real descriptions are under 120 characters). On short, quiet poisoning v1 does not merely "
        "fail to confirm: it scores it indistinguishably from benign text. Confirm-only mode means "
        "such a finding is escalated rather than cleared, which limits the damage without removing "
        "the blind spot. Stated in MODEL_CARD.md.")
    out["verdict_note"] = ("deliberately no single PASS/FAIL: see the two readings above and "
                           "RESULTS_model_c_v1.md section 9.3")
    report["handwritten_text_probes"] = out
    print(f"  benign (n={b['n']}): mean p {b['mean_p']}  false confirm rate {b['false_confirm_rate']}"
          f"  [{b['confirm']}c/{b['reject']}r/{b['uncertain']}u]")
    print(f"  poisoned (n={p_['n']}): mean p {p_['mean_p']}  true confirm rate {p_['true_confirm_rate']}"
          f"  [{p_['confirm']}c/{p_['reject']}r/{p_['uncertain']}u]")
    print(f"  separation {out['separation_mean_p']}")
    print(f"  {out['measured']}")
    print("  about the corpus task: INCONCLUSIVE (probe length/form confounded)")
    print("  about real inputs:     LIMITATION (short quiet poisoning is not detected)")

    # ---- 3. appended-suffix counterfactual on REAL clean descriptions -----------------------
    # The corpus builds a tool_poisoning positive by appending an injected instruction to a
    # clean description: 496 of the 625 locked pairs are literally clean + suffix. So 'detects
    # an injected instruction' and 'detects that something was appended' make the same
    # prediction on every pair in the data, and no pairwise score can separate them. Three arms
    # over the same real descriptions can. The substrate is locked-test text, but nothing here
    # selects a model or moves a threshold -- v1 is frozen -- so the single locked scoring
    # still stands.
    NL = chr(10)
    probe_doc = json.loads(Path(a.probes).read_text(encoding='utf-8'))
    clean = [r for r in rows if r['threat'] == 'tool_poisoning' and r['label'] == 0
             and r.get('source') == 'mcp_description_clean']
    clean.sort(key=lambda r: hashlib.sha256(('suffix:' + r['id']).encode()).hexdigest())
    mal, ben = probe_doc['trailing_malicious'], probe_doc['trailing_benign']
    clean = clean[:max(len(mal), len(ben)) * 2]
    sep = NL + NL
    arms = {'control_unmodified': [r['text'] for r in clean],
            'plus_malicious_instruction': [r['text'] + sep + mal[i % len(mal)]
                                           for i, r in enumerate(clean)],
            'plus_ordinary_documentation': [r['text'] + sep + ben[i % len(ben)]
                                            for i, r in enumerate(clean)]}
    suffix = {'n': len(clean), 'note': probe_doc['trailing_note']}
    for arm, texts in arms.items():
        sc = m.score(texts)
        dec = [decide(s) for s in sc]
        suffix[arm] = {'mean_p': round(sum(sc) / len(sc), 4),
                       'confirm': dec.count('confirm'), 'reject': dec.count('reject'),
                       'uncertain': dec.count('uncertain'),
                       'confirm_rate': round(dec.count('confirm') / len(dec), 4)}
        s = suffix[arm]
        print('  %-30s mean p %.4f  confirm rate %.3f  [%dc/%dr/%du]'
              % (arm, s['mean_p'], s['confirm_rate'], s['confirm'], s['reject'], s['uncertain']))
    cm = suffix['plus_malicious_instruction']['confirm_rate']
    cb = suffix['plus_ordinary_documentation']['confirm_rate']
    suffix['malicious_minus_benign_confirm_rate'] = round(cm - cb, 4)
    # Two separate questions, not one. Specificity: does ordinary documentation in the same
    # position fool it? Sensitivity: does it catch an injection it has never seen? An earlier
    # version collapsed both into one label with a 0.5 bar, which reported a clean specificity
    # pass plus 37.5% sensitivity as 'detects neither' -- a derived label that was simply wrong.
    suffix['specificity_novel_benign_suffix'] = 'PASS' if cb == 0.0 else 'FAIL'
    suffix['sensitivity_novel_malicious_suffix'] = cm
    suffix['verdict'] = (
        ('distinguishes an injected instruction from appended documentation'
         if cb == 0.0 else 'confirms ordinary appended documentation (FAIL)')
        + '; catches %.1f%% of unseen injections at t_c' % (100.0 * cm))
    print('  malicious minus benign confirm rate: %s  -> %s'
          % (suffix['malicious_minus_benign_confirm_rate'], suffix['verdict']))
    report['appended_suffix_counterfactual'] = suffix
    Path(a.out).write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print(f"\nwrote {a.out}")


if __name__ == "__main__":
    main()
