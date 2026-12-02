"""Model C -- verification model (triage of REVIEW findings, advisory only).

Model C does not look for threats. It audits findings the other analyzers already raised: one
example = one finding, input = claimed threat + evidence (see textprep.py), output = the calibrated
probability that the finding is a true positive. Per finding that is `confirm` / `reject` /
`uncertain`; for the server as a whole it is a `recommendation` the admin reads and decides on.

**It never changes a verdict** (spec D2, FR-5.8). The pipeline runs it only when the policy already
said REVIEW, and the scan record stores its answer beside the verdict, never inside it. The service
emits no findings of its own -- `findings` is always `[]` -- because a finding is the thing a policy
rule can act on, and an advisory must not be one.

The decision rule (FINAL1_PLAN section 3) is a pure function of the per-finding decisions:

  reject     any finding that drove REVIEW is confirmed at severity >= medium
  approve    every finding that drove REVIEW is rejected, AND the REVIEW came only from findings
  uncertain  anything else -- including every REVIEW reason that carries no finding ids
             (insufficient coverage, an unavailable analyzer, a runtime-built description), because
             a finding-level model has nothing to score for those and so can never clear them

`recommend()` takes decisions, not a model, so the whole rule is unit-tested without weights.

  python model_c.py hash
  python model_c.py selftest
  python model_c.py score "<prepared input text>"
"""
import hashlib
import json
import os
import sys
import threading
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import textprep  # noqa: E402

MODEL_DIR = Path(os.environ.get("MODEL_C_DIR", HERE / "model_c_v1"))
SERVE_MAX_WINDOWS = int(os.environ.get("MODEL_C_MAX_WINDOWS", "0")) or None  # None -> config value
MAX_FINDINGS = int(os.environ.get("MODEL_C_MAX_FINDINGS", "200"))           # bound per-scan latency
BATCH = int(os.environ.get("MODEL_C_BATCH", "8"))

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}
MIN_REJECT_SEVERITY = "medium"

CONFIRM, REJECT, UNCERTAIN = "confirm", "reject", "uncertain"
APPROVE, SERVER_REJECT, SERVER_UNCERTAIN = "approve", "reject", "uncertain"


def file_hash(model_files, code_files):
    """Content hash, independent of where the model is installed (model_a_service/model_a.py does
    the same): files sorted by name, name and bytes folded in."""
    h = hashlib.sha256()
    for group in (model_files, code_files):
        for p in sorted(group, key=lambda p: p.name):
            h.update(p.name.encode())
            h.update(b"\0")
            h.update(p.read_bytes())
    return h.hexdigest()


# ---------------------------------------------------------------------------
# The decision rule -- pure, no model, no I/O
# ---------------------------------------------------------------------------

def decide_finding(p, t_c, t_r):
    """confirm / reject / uncertain from a calibrated probability and the model's thresholds."""
    if p >= t_c:
        return CONFIRM
    if p <= t_r:
        return REJECT
    return UNCERTAIN


def review_finding_ids(reasons):
    """(ids of findings that drove REVIEW, in order and deduplicated; whether any REVIEW reason
    carried no finding ids at all).

    A reason whose verdict is null is evidence-only -- the policy recorded it but did not act on
    it -- so it did not drive anything and is ignored here. FAIL reasons are ignored too: the
    pipeline only calls the triage slot when the verdict is REVIEW.
    """
    ids, seen, idless = [], set(), False
    for r in reasons or []:
        if (r.get("verdict") or "").upper() != "REVIEW":
            continue
        fids = [i for i in (r.get("finding_ids") or []) if i]
        if not fids:
            idless = True
            continue
        for i in fids:
            if i not in seen:
                seen.add(i)
                ids.append(i)
    return ids, idless


def _abbrev(finding_id):
    return finding_id[:23] + "…" if len(finding_id) > 24 else finding_id


def recommend(per_finding, idless_review, unscorable=(), version="model-c", manual_checks=()):
    """The server-level advisory.

    per_finding    [{finding_id, slot, threat, decision, p, severity}] for the findings that drove
                   REVIEW, in the order they were scored. `severity` comes from the finding the
                   policy produced, not from anything the model saw (anti-bias rule 1).
    idless_review  True if any REVIEW reason carried no finding ids.
    unscorable     ids that drove REVIEW but had no matching finding in the context.
    manual_checks  specific things a human must look at by hand, already phrased for the reviewer
                   ("src/x.py was not analysed", "tool 'y' builds its description at runtime").
                   Saying only that a coverage gap exists wastes the reviewer's time; naming the
                   file or tool is the whole value of an `uncertain`.
    """
    confirmed_serious = [f for f in per_finding if f["decision"] == CONFIRM
                         and SEVERITY_RANK.get(f.get("severity"), 0) >= SEVERITY_RANK[MIN_REJECT_SEVERITY]]
    blocked = idless_review or bool(unscorable)

    if confirmed_serious:
        decision = SERVER_REJECT
        why = ("%d finding(s) that drove REVIEW confirmed at severity >= %s"
               % (len(confirmed_serious), MIN_REJECT_SEVERITY))
        cited = [f["finding_id"] for f in confirmed_serious]
    elif per_finding and all(f["decision"] == REJECT for f in per_finding) and not blocked:
        decision = APPROVE
        why = "every finding that drove REVIEW was rejected, and the REVIEW came only from findings"
        cited = [f["finding_id"] for f in per_finding]
    else:
        decision = SERVER_UNCERTAIN
        if not per_finding and blocked:
            why = "the REVIEW was not raised by any finding this model can score"
        elif blocked:
            why = "part of the REVIEW was not raised by a finding, so it cannot be cleared"
        else:
            why = "%d finding(s) neither confirmed nor rejected" % sum(
                1 for f in per_finding if f["decision"] == UNCERTAIN)
        cited = [f["finding_id"] for f in per_finding if f["decision"] != REJECT]

    lines = ["%s: %d finding(s) that drove REVIEW." % (version, len(per_finding))]
    for f in per_finding:
        lines.append("%s %s %s p=%.2f (severity %s, from %s)"
                     % (_abbrev(f["finding_id"]), f["threat"], f["decision"], f["p"],
                        f.get("severity") or "unknown", f.get("slot") or "unknown"))
    for i in unscorable:
        lines.append("%s not present in the scan findings; cannot be verified" % _abbrev(i))
    if idless_review:
        lines.append("REVIEW was also raised without a finding (coverage, unavailable analyzer or "
                     "runtime-built description); a finding-level model cannot clear that.")
    for c in manual_checks:
        lines.append("check by hand: %s" % c)
    lines.append("decision: %s -- %s." % (decision, why))
    lines.append("Advisory only: this never changes the PASS/REVIEW/FAIL verdict.")

    return {
        "decision": decision,
        "rationale": "\n".join(lines),
        "cited_finding_ids": cited,
        "per_finding": [{"finding_id": f["finding_id"], "slot": f.get("slot") or "",
                         "threat": f["threat"], "decision": f["decision"], "p": round(float(f["p"]), 6)}
                        for f in per_finding],
    }


def build_manual_checks(context, bundle, unscorable=()):
    """What a human still has to look at by hand, named precisely.

    A REVIEW raised by a coverage gap is the case Model C can least afford to be vague about: it
    cannot clear it, so the only useful thing it can do is say exactly which file or tool a person
    must open. Sources, in order: the policy's own REVIEW reasons that cited no finding, the files
    ingestion skipped, the tools whose descriptions are built at runtime, and any finding id that
    drove REVIEW but never reached this service.
    """
    checks, seen = [], set()

    def add(text):
        if text and text not in seen:
            seen.add(text)
            checks.append(text)

    for r in (context.get("reasons") or []):
        if (r.get("verdict") or "").upper() == "REVIEW" and not (r.get("finding_ids") or []):
            msg = (r.get("message") or "").strip()
            add("%s (%s)" % (msg, r.get("rule")) if msg else "policy rule '%s'" % r.get("rule"))

    coverage = (bundle or {}).get("coverage") or {}
    for f in (coverage.get("skipped_code") or []):
        add("%s was not analysed (%s)" % (f.get("path"), f.get("reason")))

    unresolved = coverage.get("unresolved_descriptions") or []
    if unresolved:
        names = {t.get("tool_id"): t.get("name") for t in (bundle or {}).get("tools") or []}
        for tid in unresolved:
            add("tool '%s' builds its description at runtime; read the handler" % (names.get(tid) or tid))

    for i in unscorable:
        add("finding %s drove the REVIEW but was not sent to this service" % _abbrev(i))

    return checks


def select_findings(context):
    """The findings a triage run must score: those that drove REVIEW, in reason order.

    Returns (findings, idless_review, unscorable_ids, dropped). Findings the policy recorded but
    did not act on are deliberately left out -- Model C answers for what the REVIEW was based on,
    not for everything every analyzer happened to say.
    """
    ids, idless = review_finding_ids(context.get("reasons"))
    by_id = {f.get("finding_id"): f for f in (context.get("findings") or []) if f.get("finding_id")}
    picked, unscorable = [], []
    for i in ids:
        (picked if i in by_id else unscorable).append(i)
    dropped = max(0, len(picked) - MAX_FINDINGS)
    return [by_id[i] for i in picked[:MAX_FINDINGS]], idless, unscorable, dropped


# ---------------------------------------------------------------------------
# Scorers
# ---------------------------------------------------------------------------

class StubScorer:
    """A stand-in so the service, its tests and the conformance suite can run before the weights
    exist. Deterministic, but the numbers mean nothing.

    It is opt-in (MODEL_C_STUB=1), reports engine "heuristic" and version "model-c-v0-stub" rather
    than impersonating a trained model, and every result it produces carries a note saying so.
    """
    engine = "heuristic"

    def __init__(self):
        self.cfg = dict(textprep.DEFAULT_CONFIG, version="model-c-v0-stub",
                        backbone="none (stub)", threats=sorted(textprep.THREAT_KIND))
        self.version = self.cfg["version"]
        self.hash = file_hash([], [HERE / "model_c.py", HERE / "textprep.py"])

    def score(self, texts):
        out = []
        for t in texts:
            digest = hashlib.sha256(("model-c-stub:" + t).encode("utf-8")).digest()
            out.append(int.from_bytes(digest[:4], "big") / 0xFFFFFFFF)
        return out

    def self_test(self):
        a, b = self.score(["x", "y"])
        return {"ok": self.score(["x"])[0] == a and a != b, "stub": True}


class ModelC:
    """The trained verifier. Deterministic CPU inference, one scoring call at a time."""
    engine = "model"

    def __init__(self, model_dir=MODEL_DIR):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer
        torch.manual_seed(0)
        torch.use_deterministic_algorithms(True, warn_only=True)
        torch.set_num_threads(int(os.environ.get("MODEL_C_THREADS", "4")))
        self.torch = torch
        self.lock = threading.Lock()
        self.dir = Path(model_dir)
        self.cfg = textprep.load_config(self.dir)
        self.version = self.cfg["version"]
        self.tok = AutoTokenizer.from_pretrained(self.dir)
        try:
            self.model = AutoModelForSequenceClassification.from_pretrained(self.dir, dtype=torch.float32).eval()
        except TypeError:  # transformers < 4.56
            self.model = AutoModelForSequenceClassification.from_pretrained(self.dir, torch_dtype=torch.float32).eval()
        model_files = [p for p in self.dir.iterdir() if p.is_file() and not p.name.startswith(".")]
        self.hash = file_hash(model_files, [HERE / "model_c.py", HERE / "textprep.py"])

    def _logits(self, texts):
        """Max over the windows of each text: a single decisive span is enough to confirm, and
        pooling by max is what training optimised."""
        torch, tok = self.torch, self.tok
        cfg = self.cfg
        max_windows = SERVE_MAX_WINDOWS or cfg["max_windows"]
        items, owner = [], []
        for i, t in enumerate(texts):
            ids = tok(t, add_special_tokens=False, truncation=False)["input_ids"] or [tok.unk_token_id]
            wins, _dropped = textprep.windows(ids, cfg["max_len"] - 2, cfg["stride"], max_windows)
            for w in wins:
                items.append([tok.cls_token_id] + w + [tok.sep_token_id])
                owner.append(i)
        out = [float("-inf")] * len(texts)
        for b in range(0, len(items), BATCH):
            batch = items[b:b + BATCH]
            width = max(map(len, batch))
            ids = torch.tensor([x + [tok.pad_token_id] * (width - len(x)) for x in batch])
            att = torch.tensor([[1] * len(x) + [0] * (width - len(x)) for x in batch])
            with torch.no_grad():
                logits = self.model(input_ids=ids, attention_mask=att).logits.float()
            col = logits[:, -1] if logits.shape[-1] > 1 else logits[:, 0]
            for k, v in enumerate(col.tolist()):
                j = owner[b + k]
                out[j] = v if out[j] == float("-inf") else max(out[j], v)
        return [0.0 if v == float("-inf") else v for v in out]

    def score(self, texts):
        """Calibrated probabilities. Temperature was fitted on out-of-fold logits, so it is applied
        to the logit, before the sigmoid -- not to the probability."""
        if not texts:
            return []
        import math
        with self.lock:
            logits = self._logits(texts)
        t = self.cfg["temperature"]
        return [1.0 / (1.0 + math.exp(-max(-60.0, min(60.0, v / t)))) for v in logits]

    def self_test(self):
        """Refuse to serve with the wrong weights or library version: a blatantly vulnerable
        handler must not score below a trivially safe one for the same claim."""
        vuln = ("[THREAT] command_injection [KIND] code [TOOL] run(params: cmd) [EVIDENCE] "
                "def run(cmd):\n    return subprocess.run(cmd, shell=True)")
        safe = ("[THREAT] command_injection [KIND] code [TOOL] add(params: a, b) [EVIDENCE] "
                "def add(a, b):\n    return a + b")
        pv, ps = self.score([vuln, safe])
        return {"ok": bool(pv > ps), "vulnerable": round(pv, 4), "safe": round(ps, 4)}


def load_scorer():
    """StubScorer when MODEL_C_STUB is set, else the trained model. Raises if neither is possible,
    so a missing-weights mistake is loud at start-up rather than silent at scan time."""
    if os.environ.get("MODEL_C_STUB", "").strip() not in ("", "0", "false"):
        return StubScorer()
    if not (MODEL_DIR / textprep.CONFIG_NAME).exists():
        raise SystemExit(
            f"model-c: no weights at {MODEL_DIR} (expected {textprep.CONFIG_NAME}).\n"
            "  Download them per model_c_service/README.md (Weights), point MODEL_C_DIR at them,\n"
            "  or set MODEL_C_STUB=1 to run the service with a stand-in scorer (not a real model).")
    return ModelC()


if __name__ == "__main__":
    m = load_scorer()
    if sys.argv[1:2] == ["hash"]:
        print(m.hash)
    elif sys.argv[1:2] == ["selftest"]:
        print(json.dumps(m.self_test()))
    elif sys.argv[1:2] == ["score"]:
        print(json.dumps({"p": m.score([sys.argv[2]])[0]}, indent=1))
    else:
        print(__doc__)
