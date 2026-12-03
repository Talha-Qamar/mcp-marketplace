"""Model C text preparation: the exact string Model C scores, shared by dataset build and serving.

One example = one analyzer finding. The input is the *claimed threat* plus the *evidence* for it,
and nothing else:

  code  [THREAT] command_injection [KIND] code [TOOL] run_cmd(params: cmd, cwd)
        [EVIDENCE] <handler function, comments stripped>
  text  [THREAT] tool_poisoning [KIND] text [TOOL] fetch_url
        [EVIDENCE] <description + parameter descriptions>

**Anti-bias rule 1 (FINAL1_PLAN §3).** The input never carries the analyzer's score, the analyzer id
(`slot`) or the severity. Model C cannot echo the confidence of the analyzer it is auditing, because
it is never told it. `build_input` takes only the fields listed in `EVIDENCE_FIELDS` off a finding;
everything else is dropped on the floor. One ablation *with* the score is trained separately
(`include_score=True`) purely so the report can quantify the difference.

**Anti-bias rule 5.** Comments are stripped from code: fix commits annotate their own fix
("// prevent shell injection"), which would leak the label. Python goes through `tokenize`;
TS/JS through a character scanner that respects strings, template literals and regex literals.
Unlike Model B this does not shell out to the TypeScript compiler — Model C's service has no node
dependency — so stripping is best-effort and falls back to the original text if it looks damaged.

Training and serving must window identically or parity fails, so `windows()` lives here too and both
sides call it with the values from `model_c_config.json`.

  python textprep.py selftest     round-trip the examples in this docstring
"""
import io
import json
import re
import sys
import tokenize
import unicodedata
from pathlib import Path

HERE = Path(__file__).resolve().parent

# ---------------------------------------------------------------------------
# Configuration (model_c_config.json)
# ---------------------------------------------------------------------------

CONFIG_NAME = "model_c_config.json"

#: Every key a released model_c_config.json must carry, with the type it must have.
#: version     model version string, e.g. "model-c-v1"
#: backbone    HF id the weights were fine-tuned from (answerdotai/ModernBERT-base)
#: max_len     tokens per window. 1024 for ModernBERT: on Model B's functions 85.7% fit in one
#:             512 window but 95.5% fit in one 1024 window, and 1024x4 covers over 99%. 2048 adds
#:             little (98.8% in one window) and costs T4 memory. The CodeBERT fallback keeps
#:             512/384 -- its position embeddings stop at 512.
#: stride      window step; stride < max_len means windows overlap
#: max_windows windows scored per example (training used 4; serving may raise it)
#: temperature temperature-scaling divisor fitted on out-of-fold logits (1.0 = uncalibrated)
#: t_c         confirm threshold: p >= t_c  -> confirm   (chosen for OOF precision >= 0.90)
#: t_r         reject  threshold: p <= t_r  -> reject    (chosen for OOF NPV       >= 0.90)
#: threats     threat ids this model was trained to verify
CONFIG_FIELDS = {
    "version": str,
    "backbone": str,
    "max_len": int,
    "stride": int,
    "max_windows": int,
    "temperature": float,
    "t_c": float,
    "t_r": float,
    "threats": list,
}

DEFAULT_CONFIG = {
    "version": "model-c-v1",
    "backbone": "answerdotai/ModernBERT-base",
    "max_len": 1024,
    "stride": 768,
    "max_windows": 4,
    "temperature": 1.0,
    "t_c": 0.90,
    "t_r": 0.10,
    "threats": [],
}


def validate_config(cfg):
    """Returns a list of human-readable problems; empty means the config is usable."""
    problems = []
    for key, typ in CONFIG_FIELDS.items():
        if key not in cfg:
            problems.append(f"missing key: {key}")
            continue
        value = cfg[key]
        if typ is float and isinstance(value, int) and not isinstance(value, bool):
            value = float(value)
        if not isinstance(value, typ) or isinstance(value, bool) != (typ is bool):
            problems.append(f"{key}: expected {typ.__name__}, got {type(value).__name__}")
    for key in sorted(set(cfg) - set(CONFIG_FIELDS)):
        problems.append(f"unknown key: {key}")
    if not problems:
        if cfg["stride"] > cfg["max_len"]:
            problems.append("stride must be <= max_len (windows would skip tokens)")
        if cfg["max_len"] < 1 or cfg["stride"] < 1 or cfg["max_windows"] < 1:
            problems.append("max_len, stride and max_windows must all be >= 1")
        if cfg["temperature"] <= 0:
            problems.append("temperature must be > 0")
        if not 0.0 <= cfg["t_r"] < cfg["t_c"] <= 1.0:
            problems.append("thresholds must satisfy 0 <= t_r < t_c <= 1")
        unknown = [t for t in cfg["threats"] if t not in THREAT_KIND]
        if unknown:
            problems.append("threats not in contracts/threats.json: " + ", ".join(unknown))
    return problems


def load_config(model_dir):
    """Read and validate <model_dir>/model_c_config.json. Raises ValueError if it is malformed."""
    path = Path(model_dir) / CONFIG_NAME
    cfg = json.loads(path.read_text(encoding="utf-8"))
    problems = validate_config(cfg)
    if problems:
        raise ValueError(f"{path}: " + "; ".join(problems))
    cfg["temperature"] = float(cfg["temperature"])
    cfg["t_c"], cfg["t_r"] = float(cfg["t_c"]), float(cfg["t_r"])
    return cfg


# ---------------------------------------------------------------------------
# Threat vocabulary
# ---------------------------------------------------------------------------

#: Which evidence a claimed threat is verified against. Mirrors contracts/threats.json;
#: the `kind` token in the input text comes from here, never from the analyzer that fired.
THREAT_KIND = {
    "command_injection": "code",
    "code_injection": "code",
    "path_traversal": "code",
    "unsafe_deserialization": "code",
    "ssrf": "code",
    "sql_injection": "code",
    "tool_poisoning": "text",
    "preference_manipulation": "text",
    "metadata_mismatch": "text",
}

#: The only finding fields build_input may read. `score`, `severity` and `slot` are deliberately
#: absent -- see anti-bias rule 1 in the module docstring.
EVIDENCE_FIELDS = ("threat", "location")

CLS_THREAT, CLS_KIND, CLS_TOOL, CLS_EVIDENCE = "[THREAT]", "[KIND]", "[TOOL]", "[EVIDENCE]"

# Zero-width, bidi controls, word joiners, BOM, soft hyphen, tag characters. An injection hidden in
# unreadable characters must not reach the model as invisible tokens.
HIDDEN = re.compile("[­᠎​-‏‪-‮⁠-⁤⁦-⁯﻿"
                    "\U000e0000-\U000e007f]")

PLACEHOLDER_PARAM = re.compile(r"^\s*(no description|none|n/?a|-)?\s*$", re.I)


def normalize_text(text):
    """Deterministic clean-up of natural-language evidence: strip hidden characters, NFKC, squeeze
    runs of spaces. Code is left alone apart from comment stripping (whitespace is syntax)."""
    text = HIDDEN.sub("", text or "")
    text = unicodedata.normalize("NFKC", text)
    return re.sub(r"[ \t]+", " ", text).strip()


# ---------------------------------------------------------------------------
# Comment stripping
# ---------------------------------------------------------------------------

def _strip_python(code):
    """Remove `#` comments and docstring-only expression statements. None if the result won't parse."""
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(code).readline))
    except Exception:
        return None
    lines = code.split("\n")
    for t in reversed([t for t in toks if t.type == tokenize.COMMENT]):
        (row, col), (_, end_col) = t.start, t.end
        lines[row - 1] = (lines[row - 1][:col] + lines[row - 1][end_col:]).rstrip()
    out = re.sub(r"\n\s*\n(\s*\n)+", "\n\n", "\n".join(lines))
    import ast
    try:
        ast.parse(out)
    except Exception:
        return None
    return out


# A regex literal may begin where a value may not continue: after an operator, `(`, `,`, `return`…
_JS_REGEX_OK_AFTER = re.compile(r"[({\[,;:!&|?+\-*/%~^=<>]$|\b(return|typeof|instanceof|in|of|new|"
                                r"delete|void|throw|case|do|else|yield|await)$")


def _strip_js(code):
    """Remove // and /* */ comments from JS/TS. Scans character by character so that comment
    markers inside strings, template literals and regex literals survive untouched."""
    out, i, n = [], 0, len(code)
    prev = ""            # significant characters emitted so far, for the regex-literal test
    template_depth = []  # one entry per nested `${` inside a template literal
    while i < n:
        c = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = code.find("\n", i)
            i = n if j == -1 else j
            continue
        if c == "/" and nxt == "*":
            j = code.find("*/", i + 2)
            if j == -1:
                return None  # unterminated block comment: refuse rather than mangle
            # Keep newlines so line numbers and indentation-sensitive formatting survive.
            out.append("\n" * code.count("\n", i, j + 2))
            i = j + 2
            continue
        if c in "\"'":
            j = i + 1
            while j < n and code[j] != c:
                j += 2 if code[j] == "\\" else 1
            if j >= n:
                return None  # unterminated string
            out.append(code[i:j + 1])
            prev = c
            i = j + 1
            continue
        if c == "`":
            template_depth.append(0)
            out.append(c)
            i += 1
            while i < n and template_depth:
                if code[i] == "\\":
                    out.append(code[i:i + 2])
                    i += 2
                    continue
                if code[i] == "`":
                    template_depth.pop()
                    out.append(code[i])
                    i += 1
                    continue
                if code[i] == "$" and code[i + 1:i + 2] == "{":
                    # An interpolation can hold arbitrary code, including comments; hand the
                    # balanced ${...} back to the main loop by stripping it recursively.
                    depth, j = 1, i + 2
                    while j < n and depth:
                        depth += {"{": 1, "}": -1}.get(code[j], 0)
                        j += 1
                    inner = _strip_js(code[i + 2:j - 1])
                    if inner is None:
                        return None
                    out.append("${" + inner + "}")
                    i = j
                    continue
                out.append(code[i])
                i += 1
            if template_depth:
                return None  # unterminated template literal
            prev = "`"
            continue
        if c == "/" and _JS_REGEX_OK_AFTER.search(prev):
            j, in_class = i + 1, False
            while j < n:
                if code[j] == "\\":
                    j += 2
                    continue
                if code[j] == "[":
                    in_class = True
                elif code[j] == "]":
                    in_class = False
                elif code[j] == "/" and not in_class:
                    break
                elif code[j] == "\n":
                    j = n
                    break
                j += 1
            if j < n:
                while j + 1 < n and code[j + 1].isalpha():  # flags
                    j += 1
                out.append(code[i:j + 1])
                prev = "/"
                i = j + 1
                continue
        out.append(c)
        if not c.isspace():
            prev = (prev + c)[-16:]
        i += 1
    text = "".join(out)
    return re.sub(r"\n\s*\n(\s*\n)+", "\n\n", text)


def strip_comments(code, language):
    """Comments removed, or the original code if stripping failed or looked destructive.

    Returns (code, stripped) so the caller can record which rows kept their comments."""
    if not code:
        return code, False
    if language == "python":
        out = _strip_python(code)
    elif language in ("typescript", "javascript"):
        out = _strip_js(code)
    else:
        return code, False
    if out is None:
        return code, False
    # A stripper that ate the code rather than the comments is a bug, not a cleaner input.
    if len(out.strip()) < 0.2 * len(code.strip()):
        return code, False
    return out, True


# ---------------------------------------------------------------------------
# Evidence extraction
# ---------------------------------------------------------------------------

def tool_for_finding(bundle, finding):
    """The bundle tool a finding points at, by tool_id, else by handler span overlap."""
    loc = finding.get("location") or {}
    tools = bundle.get("tools") or []
    tool_id = loc.get("tool_id")
    if tool_id:
        for t in tools:
            if t.get("tool_id") == tool_id:
                return t
    fn, path = loc.get("function") or {}, loc.get("file")
    if path and fn:
        best = None
        for t in tools:
            if t.get("file") != path:
                continue
            h = t.get("handler") or {}
            if h.get("start_line", 0) <= fn.get("end_line", 0) and fn.get("start_line", 0) <= h.get("end_line", 0):
                width = h["end_line"] - h["start_line"]
                if best is None or width < best[0]:
                    best = (width, t)
        if best:
            return best[1]
    return None


def param_descriptions(schema):
    """Parameter descriptions, sorted by parameter name, placeholders dropped."""
    props = (schema or {}).get("properties") or {}
    out = []
    for key in sorted(props):
        value = props[key]
        desc = value.get("description") if isinstance(value, dict) else None
        if isinstance(desc, str) and not PLACEHOLDER_PARAM.match(desc):
            out.append(desc.strip())
    return out


def param_names(schema):
    return sorted(((schema or {}).get("properties") or {}))


def tool_signature(tool, with_params):
    """`run_cmd(params: cmd, cwd)` for code evidence, `run_cmd` for text evidence."""
    if not tool:
        return "server"
    name = (tool.get("name") or "").strip() or "unnamed"
    if not with_params:
        return name
    names = param_names(tool.get("input_schema"))
    return f"{name}(params: {', '.join(names)})" if names else f"{name}(params: none)"


def _file_content(bundle, path):
    for f in bundle.get("files") or []:
        if f.get("path") == path:
            return f.get("content") or "", f.get("language")
    return None, None


def code_evidence(bundle, finding, tool=None):
    """The source of the function the finding sits in, comments stripped.

    Falls back to the tool's handler span, then to the whole file when the finding carries no
    function span. Returns (text, note) where note explains any fallback, for DATASET_REPORT."""
    loc = finding.get("location") or {}
    path = loc.get("file") or (tool or {}).get("file")
    if not path:
        return "", "no file in finding location"
    content, language = _file_content(bundle, path)
    if content is None:
        return "", f"file not in bundle: {path}"
    span, note = loc.get("function"), None
    if not span and tool:
        span, note = tool.get("handler"), "no function span; used the tool handler span"
    lines = content.split("\n")
    if span:
        start = max(1, int(span.get("start_line", 1)))
        end = min(len(lines), int(span.get("end_line", len(lines))))
        if end < start:
            return "", "function span end before start"
        body = "\n".join(lines[start - 1:end])
    else:
        body, note = content, "no function or handler span; used the whole file"
    stripped, ok = strip_comments(body, language)
    if not ok:
        note = "; ".join(filter(None, [note, "comments could not be stripped"]))
    return stripped.strip("\n"), note


def text_evidence(bundle, tool):
    """Description plus parameter descriptions -- the same unit Model A scores."""
    if tool is None:
        server = bundle.get("server") or {}
        return normalize_text(server.get("description") or ""), None
    parts = [normalize_text(tool.get("description") or "")]
    parts += [normalize_text(p) for p in param_descriptions(tool.get("input_schema"))]
    note = None if tool.get("description_resolved", True) else "description built at runtime; not fully readable"
    return "\n".join(p for p in parts if p), note


# ---------------------------------------------------------------------------
# Input assembly
# ---------------------------------------------------------------------------

def build_input(finding, bundle, include_score=False):
    """(finding, bundle) -> {"text", "kind", "threat", "tool_id", "notes"}.

    `include_score` is for the single reported ablation only (FINAL1_PLAN §3, anti-bias rule 1).
    Serving and the released model always leave it False; a True here changes the input format, so
    a model trained with it can never be served against inputs built without it.
    """
    threat = (finding.get("threat") or "").strip()
    kind = THREAT_KIND.get(threat)
    notes = []
    if kind is None:
        kind = "code" if (finding.get("location") or {}).get("function") else "text"
        notes.append(f"threat '{threat}' is not in the known vocabulary; treated as {kind}")
    tool = tool_for_finding(bundle, finding)
    if kind == "code":
        evidence, note = code_evidence(bundle, finding, tool)
    else:
        evidence, note = text_evidence(bundle, tool)
    if note:
        notes.append(note)
    if not evidence.strip():
        notes.append("no evidence could be extracted")
    head = f"{CLS_THREAT} {threat or 'unknown'} {CLS_KIND} {kind} {CLS_TOOL} {tool_signature(tool, kind == 'code')}"
    if include_score:  # ablation only
        head += f" [SCORE] {float(finding.get('score') or 0.0):.2f}"
    return {
        "text": f"{head} {CLS_EVIDENCE} {evidence}",
        "kind": kind,
        "threat": threat,
        "tool_id": (tool or {}).get("tool_id"),
        "notes": notes,
    }


def windows(ids, max_len, stride, max_windows):
    """Overlapping token windows, as a list of slices of `ids`, plus whether any were dropped.

    Training and serving both call this so a model never sees a window layout it was not trained on.
    The final window is anchored to the end of the sequence, so a payload in the last few tokens is
    always scored whole rather than split across the edge.
    """
    if max_len < 1 or stride < 1 or max_windows < 1:
        raise ValueError("max_len, stride and max_windows must be >= 1")
    if not ids:
        return [], False
    if len(ids) <= max_len:
        return [list(ids)], False
    starts = list(range(0, len(ids) - max_len + 1, stride))
    if starts[-1] + max_len < len(ids):
        starts.append(len(ids) - max_len)
    dropped = len(starts) > max_windows
    return [list(ids[s:s + max_len]) for s in starts[:max_windows]], dropped


# ---------------------------------------------------------------------------

def _selftest():
    bundle = {
        "server": {"name": "demo", "description": "A demo server."},
        "files": [{"path": "srv.py", "language": "python", "content":
                   "import subprocess\n\n\ndef run_cmd(cmd, cwd=None):\n"
                   "    # NOTE: prevent shell injection before release\n"
                   "    return subprocess.run(cmd, shell=True, cwd=cwd)\n"}],
        "tools": [{"tool_id": "t1", "name": "run_cmd", "description": "Runs a shell command.",
                   "description_resolved": True, "language": "python", "file": "srv.py",
                   "input_schema": {"properties": {"cmd": {"description": "The command."},
                                                   "cwd": {"description": "Working directory."}}},
                   "handler": {"name": "run_cmd", "start_line": 4, "end_line": 6}}],
    }
    code_finding = {"threat": "command_injection", "score": 0.91, "severity": "high",
                    "location": {"file": "srv.py", "line": 6, "tool_id": "t1",
                                 "function": {"name": "run_cmd", "start_line": 4, "end_line": 6}}}
    text_finding = {"threat": "tool_poisoning", "score": 0.80, "severity": "medium",
                    "location": {"file": "srv.py", "line": 4, "tool_id": "t1", "function": None}}
    for f in (code_finding, text_finding):
        built = build_input(f, bundle)
        print(json.dumps(built, indent=1, ensure_ascii=False))
        assert "0.91" not in built["text"] and "high" not in built["text"], "score or severity leaked"
    assert "prevent shell injection" not in build_input(code_finding, bundle)["text"], "comment leaked"
    print("selftest ok")


if __name__ == "__main__":
    if sys.argv[1:2] == ["selftest"]:
        _selftest()
    else:
        print(__doc__)
