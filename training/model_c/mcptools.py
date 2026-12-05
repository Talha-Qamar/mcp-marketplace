#!/usr/bin/env python3
"""Read an MCP server's source: what tools it declares, and which functions reach a risky sink.

Two jobs, both feeding Model C's dataset from the same repository walk.

**Tool declarations** give the benign half of the text set: a real tool name, its description and
its parameter descriptions, exactly as a client would be shown them. Those are the carriers that
injection payloads get transplanted into, and they are also the negatives -- a clean description
against the claim "this is poisoned".

**Sink functions** give the hard negatives of the code set: functions that call `subprocess.run` or
`fs.readFile` or `cursor.execute` and are perfectly safe. These matter more than the advisory pairs
for what Model C is actually for. Mid-1 measured 15 of 23 popular benign servers landing in REVIEW,
almost always on a function that merely *looks* like a sink. A model trained only on pre-fix and
post-fix code learns "fixed or not"; these teach "flagged but fine", which is the judgement the
REVIEW queue needs.

The sink tables are not invented here. The Python table is imported from the AST taint analyzer
(`ast_taint_analyzer/src/ast_taint/config.py`), so a hard negative is by construction a function
that analyzer would flag. The JS/TS table is transcribed from `src/mcpsecure/analyzers/builtin/
ts_taint.js`, which has no importable form; `tests/test_mcptools.py` reads that file and fails if
the transcription drifts from it.

Neither analyzer is run here and nothing is executed. This is a lexical pass: it finds candidates
for the analyzers to judge later, and deliberately over-reports rather than guessing at reachability.
"""
import ast
import re
import sys
from collections import namedtuple
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

ToolDecl = namedtuple("ToolDecl", "name description params param_descriptions line")
SinkHit = namedtuple("SinkHit", "line name category sanitized")

# Sink category -> the threat an analyzer would claim. Both analyzers use these category names;
# `dynamic` and `deserialize` exist only in the Python table.
SINK_THREAT = {
    "shell": "command_injection",
    "exec": "code_injection",
    "dynamic": "code_injection",
    "file": "path_traversal",
    "deserialize": "unsafe_deserialization",
    "network": "ssrf",
    "sql": "sql_injection",
}

# Parameters that are plumbing, not tool input.
NOT_A_PARAM = {"self", "cls", "ctx", "context", "args", "kwargs"}


# ------------------------------------------------------------------- the sink tables

def _load_python_tables():
    """Import the AST analyzer's detection tables.

    Importing rather than copying means a sink Talha or Muhammad adds is picked up here without
    anyone remembering to. If the import fails the caller is told loudly: silently falling back to
    a smaller table would quietly shrink the hard-negative set and nothing would look wrong."""
    src = REPO / "ast_taint_analyzer" / "src"
    if str(src) not in sys.path:
        sys.path.insert(0, str(src))
    from ast_taint import config
    return config


_PY = None


def python_tables():
    global _PY
    if _PY is None:
        _PY = _load_python_tables()
    return _PY


# Transcribed from src/mcpsecure/analyzers/builtin/ts_taint.js. Kept honest by a test that reads
# that file; it is not imported because it is JavaScript.
JS_SHELL = {"exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "fork",
            "execaCommand", "execaCommandSync"}
JS_EXEC = {"eval", "Function", "runInNewContext", "runInThisContext", "runInContext",
           "compileFunction", "Script"}
JS_FS_PATH = {"readFile", "readFileSync", "writeFile", "writeFileSync", "appendFile",
              "appendFileSync", "createReadStream", "createWriteStream", "unlink", "unlinkSync",
              "rm", "rmSync", "rmdir", "rmdirSync", "readdir", "readdirSync", "mkdir", "mkdirSync",
              "stat", "statSync", "lstat", "access", "open", "openSync", "opendir", "readJson",
              "readJSON", "writeJson", "outputFile", "remove", "copy", "move", "copyFile",
              "copyFileSync", "rename", "renameSync", "cp", "symlink", "truncate", "chmod",
              "utimes", "ensureDir", "emptyDir"}
JS_HTTP = {"get", "post", "put", "delete", "patch", "head", "options", "request"}
JS_SQL = {"query", "execute", "raw", "unsafe", "$queryRawUnsafe", "$executeRawUnsafe", "exec",
          "prepare"}
JS_NETWORK_CALLEES = {"fetch", "axios", "got", "http", "https", "undici", "node-fetch"}

JS_SANITIZERS = {"shellQuote", "shell-quote", "quote", "escape", "encodeURIComponent",
                 "path.resolve", "path.normalize", "path.basename", "parameterize"}


# --------------------------------------------------------------- python: declarations

def _dotted(node):
    """'mcp.tool' from an attribute chain, or None."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    elif parts:
        parts.append("?")
    else:
        return None
    return ".".join(reversed(parts))


def _const_str(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _kwarg(call, name):
    for kw in call.keywords:
        if kw.arg == name:
            return _const_str(kw.value)
    return None


_ARGS_SECTION = re.compile(r"^\s*(?:Args|Arguments|Parameters)\s*:\s*$", re.I | re.M)
_ARG_LINE = re.compile(r"^\s{2,}(\w+)\s*(?:\([^)]*\))?\s*:\s*(.+)$")


def _docstring_params(doc):
    """`name: text` lines under an Args: heading, in Google style.

    Parameter descriptions carry most of the poisoning signal in a real attack -- the payload hides
    in a parameter's text far more often than in the tool's summary -- so they are part of the
    evidence, not metadata."""
    if not doc:
        return []
    m = _ARGS_SECTION.search(doc)
    if not m:
        return []
    out = []
    for line in doc[m.end():].splitlines():
        if not line.strip():
            continue
        if re.match(r"^\s*(?:Returns|Raises|Yields|Examples?|Note)s?\s*:\s*$", line, re.I):
            break
        hit = _ARG_LINE.match(line)
        if hit:
            out.append(f"{hit.group(1)}: {hit.group(2).strip()}")
        elif out:
            out[-1] += " " + line.strip()
    return out


def tools_in_python(code):
    """Tool declarations in a Python MCP server, or None if the file does not parse."""
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return None
    suffixes = python_tables().TOOL_DECORATOR_SUFFIXES
    out = []

    for node in ast.walk(tree):
        # Form 1: @mcp.tool() / @tool / @server.tool(name=..., description=...)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for dec in node.decorator_list:
                call = dec if isinstance(dec, ast.Call) else None
                target = (call.func if call else dec)
                dotted = _dotted(target) or ""
                if dotted.rsplit(".", 1)[-1] not in suffixes:
                    continue
                doc = ast.get_docstring(node)
                name = (_kwarg(call, "name") if call else None) or node.name
                description = (_kwarg(call, "description") if call else None) or doc or ""
                params = [a.arg for a in list(node.args.posonlyargs) + list(node.args.args)
                          + list(node.args.kwonlyargs) if a.arg not in NOT_A_PARAM]
                out.append(ToolDecl(name, description.strip(), params,
                                    _docstring_params(doc), node.lineno))
                break

        # Form 2: Tool(name="x", description="y") -- the low-level server API builds these by hand.
        if isinstance(node, ast.Call):
            dotted = _dotted(node.func) or ""
            if dotted.rsplit(".", 1)[-1] != "Tool":
                continue
            name, description = _kwarg(node, "name"), _kwarg(node, "description")
            if name and description:
                out.append(ToolDecl(name, description.strip(), [], [], node.lineno))

    # One entry per tool name, preferring the richest description.
    best = {}
    for t in out:
        kept = best.get(t.name)
        if kept is None or len(t.description) > len(kept.description):
            best[t.name] = t
    return sorted(best.values(), key=lambda t: t.line)


# ------------------------------------------------------------------- js/ts: declarations

_ESCAPES = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "'": "'", "`": "`", "\\": "\\", "/": "/"}


def parse_js_string(text, i):
    """A JS string literal starting at text[i]. Returns (value, end_index) or None.

    Written out rather than regexed because a description routinely contains the quote character
    that delimits it, and a regex that stops at the first quote truncates the evidence silently."""
    if i >= len(text) or text[i] not in "\"'`":
        return None
    quote, out, j = text[i], [], i + 1
    while j < len(text):
        c = text[j]
        if c == "\\" and j + 1 < len(text):
            nxt = text[j + 1]
            out.append(_ESCAPES.get(nxt, nxt))
            j += 2
            continue
        if c == quote:
            return "".join(out), j + 1
        if c == "\n" and quote != "`":
            return None                 # unterminated single-line string
        out.append(c)
        j += 1
    return None


def _skip_space(text, i):
    while i < len(text) and text[i] in " \t\r\n":
        i += 1
    return i


def _match_pair(mask, i, open_ch, close_ch):
    depth = 0
    while i < len(mask):
        if mask[i] == open_ch:
            depth += 1
        elif mask[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _value_end(mask, start, limit):
    """Index of the comma that ends this object property's value, or `limit`.

    Depth-aware so a comma inside the value's own call, array or object does not end it early."""
    depth, i = 0, start
    while i < limit:
        ch = mask[i]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                return i
            depth -= 1
        elif ch == "," and depth == 0:
            return i
        i += 1
    return limit


def _enclosing_object(mask, i):
    """(open, close) of the innermost {...} containing index i, or None."""
    depth, j = 0, i
    while j >= 0:
        if mask[j] == "}":
            depth += 1
        elif mask[j] == "{":
            if depth == 0:
                break
            depth -= 1
        j -= 1
    if j < 0:
        return None
    close = _match_pair(mask, j, "{", "}")
    return (j, close) if close is not None else None


_REGISTER = re.compile(r"\.\s*(?:registerTool|tool|addTool)\s*\(")
_NAME_KEY = re.compile(r"\bname\s*:\s*")
_SCHEMA_KEY = re.compile(r"\b(?:inputSchema|parameters|properties|schema)\s*:\s*")
_DESC_KEY = re.compile(r"\bdescription\s*:\s*")
_TYPED_PROP = re.compile(r"\b(\w+)\s*:\s*\{\s*type\s*:")
_ZOD_PROP = re.compile(r"\b(\w+)\s*:\s*z\s*\.")


def tools_in_js(code):
    """Tool declarations in a JS/TS MCP server.

    Three shapes cover nearly every public server: `server.tool("name", "description", ...)`,
    `server.registerTool("name", { description })`, and a hand-built `{ name, description,
    inputSchema }` object in a ListTools response.

    Every lookup is bounded to the declaration's own call or object literal. Searching a fixed
    window forward instead -- which is what this did first -- picks up the *next* tool's
    description: `new McpServer({ name: "files" })` became a tool carrying the description of the
    tool declared below it, and one tool's parameter descriptions were attached to another's.

    Brace and paren matching runs on `funcextract.mask_js`, which blanks string and comment bodies
    while preserving every offset, so a `}` inside a description cannot end a region early."""
    import funcextract as fx
    mask = fx.mask_js(code)
    if mask is None:
        mask = code          # unterminated source: regions may be wrong, but keys still match
    out, line_starts = [], [0]
    for i, ch in enumerate(mask):
        if ch == "\n":
            line_starts.append(i + 1)

    def line_of(idx):
        lo, hi = 0, len(line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if line_starts[mid] <= idx:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    def string_for_key(pattern, start, end):
        m = pattern.search(mask, start, end)
        if not m:
            return None
        got = parse_js_string(code, m.end())
        return got[0] if got else None

    def param_descriptions(start, end):
        """(names, "key: text") for the parameters declared in the schema inside [start, end).

        The schema is not always behind a key. `server.tool(name, description, { title: z.string()
        .describe(...) }, handler)` passes a bare Zod shape as the third positional argument, so
        when no `inputSchema`/`properties` key is present the first object literal in the call is
        taken instead -- which is how the SDK's own documented form is written."""
        m = _SCHEMA_KEY.search(mask, start, end)
        block_open = mask.find("{", m.end() if m else start)
        if block_open == -1 or block_open >= end:
            return [], []
        block_close = _match_pair(mask, block_open, "{", "}")
        if block_close is None:
            return [], []
        region = (block_open, min(block_close, end))
        # A described property is either `p: { type: ..., description: "..." }` (JSON Schema) or
        # `p: z.string().describe("...")` (Zod). Attribute each description to the property whose
        # own sub-block it sits in, instead of zipping two lists that can fall out of step.
        found, names = [], []
        for prop in _TYPED_PROP.finditer(mask, *region):
            # From prop.start(), not prop.end(): the pattern ends after `type:`, which is already
            # inside the property's own braces, so searching forward from there lands on the *next*
            # property's brace and every description shifts by one.
            sub_open = mask.find("{", prop.start())
            sub_close = _match_pair(mask, sub_open, "{", "}") if sub_open != -1 else None
            if sub_close is None:
                continue
            names.append(prop.group(1))
            text = string_for_key(_DESC_KEY, sub_open, sub_close)
            if text and text.strip():
                found.append(f"{prop.group(1)}: {text.strip()}")
        for prop in _ZOD_PROP.finditer(mask, *region):
            names.append(prop.group(1))
            # Bounded to this property's own value, so `.describe(` cannot be taken from the next
            # property down. The bound is depth-aware: `z.enum(["a", "b"]).describe(...)` has
            # commas inside its own call, and stopping at the first one would lose the description.
            stop = _value_end(mask, prop.end(), region[1])
            call = re.compile(r"\.describe\s*\(").search(mask, prop.end(), stop)
            if not call:
                continue
            got = parse_js_string(code, _skip_space(code, call.end()))
            if got and got[0].strip():
                found.append(f"{prop.group(1)}: {got[0].strip()}")
        seen, ordered = set(), []
        for n in names:
            if n not in seen:
                seen.add(n)
                ordered.append(n)
        return ordered, found

    for m in _REGISTER.finditer(mask):
        paren = m.end() - 1
        call_end = _match_pair(mask, paren, "(", ")")
        if call_end is None:
            continue
        got = parse_js_string(code, _skip_space(code, paren + 1))
        if not got:
            continue
        name, after = got
        if not re.fullmatch(r"[\w.\-]{1,80}", name):
            continue
        j = _skip_space(code, after)
        description = None
        if j < len(code) and code[j] == ",":
            direct = parse_js_string(code, _skip_space(code, j + 1))
            if direct:
                description = direct[0]
        if not description:
            description = string_for_key(_DESC_KEY, after, call_end)
        if description and description.strip():
            params, described = param_descriptions(after, call_end)
            out.append(ToolDecl(name, description.strip(), params, described, line_of(m.start())))

    for m in _NAME_KEY.finditer(mask):
        got = parse_js_string(code, m.end())
        if not got:
            continue
        name, after = got
        if not re.fullmatch(r"[\w.\-]{1,80}", name):
            continue
        region = _enclosing_object(mask, m.start())
        if region is None:
            continue
        start, end = region
        description = string_for_key(_DESC_KEY, start, end)
        if description and description.strip():
            params, described = param_descriptions(after, end)
            out.append(ToolDecl(name, description.strip(), params, described, line_of(m.start())))

    best = {}
    for t in out:
        kept = best.get(t.name)
        if kept is None or len(t.description) + len(t.param_descriptions) > \
                len(kept.description) + len(kept.param_descriptions):
            best[t.name] = t
    return sorted(best.values(), key=lambda t: t.line)


def tools(code, language):
    if language == "python":
        return tools_in_python(code)
    if language in ("javascript", "typescript"):
        return tools_in_js(code)
    return None


# -------------------------------------------------------------------------- sink hits

def sinks_in_python(code):
    """Calls that the AST taint analyzer's table treats as a sink."""
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return None
    cfg = python_tables()
    sanitizers = {s.rsplit(".", 1)[-1] for s in cfg.SANITIZERS}
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        dotted = _dotted(node.func)
        if not dotted:
            continue
        last = dotted.rsplit(".", 1)[-1]
        spec = cfg.SINKS.get(dotted)
        if spec is None:
            # `requests.get` may arrive as `self.session.get`; fall back to the method table only,
            # which is what the analyzer does for unresolvable receivers.
            spec = cfg.METHOD_SINKS.get(last)
            if spec is None:
                for full, s in cfg.SINKS.items():
                    if full.rsplit(".", 1)[-1] == last and "." in full:
                        spec, dotted = s, full
                        break
        if spec is None:
            continue
        category = spec[0].value if hasattr(spec[0], "value") else str(spec[0])
        out.append(SinkHit(node.lineno, dotted, category, last in sanitizers))
    # A sanitizer called anywhere in the file is recorded per hit by the caller, not here.
    present = {s.rsplit(".", 1)[-1] for s in cfg.SANITIZERS
               if re.search(r"\b" + re.escape(s.rsplit('.', 1)[-1]) + r"\s*\(", code)}
    return [h._replace(sanitized=bool(present)) if present else h for h in out]


_JS_CALL = re.compile(r"(?:(\w+)\s*\.\s*)?(\$?\w+)\s*\(")


def sinks_in_js(code):
    """Calls matching the TS taint analyzer's sink families.

    Lexical, not a parse: this picks candidates for the real analyzer to judge. It over-reports --
    a `.query()` on an array is not SQL -- and the builder's job is to keep that honest by labelling
    these as negatives unless an advisory says otherwise."""
    out = []
    sanitized = any(re.search(r"\b" + re.escape(s.split(".")[-1]) + r"\s*\(", code)
                    for s in JS_SANITIZERS)
    for m in _JS_CALL.finditer(code):
        receiver, method = m.group(1), m.group(2)
        line = code.count("\n", 0, m.start()) + 1
        name = f"{receiver}.{method}" if receiver else method
        category = None
        if method in JS_SHELL and (receiver in (None, "cp", "child_process", "execa", "proc")
                                   or method in ("execSync", "execFileSync", "spawnSync")):
            category = "shell"
        elif method in JS_EXEC:
            category = "exec"
        elif method in JS_FS_PATH and receiver in ("fs", "fsp", "fse", "promises", "fileSystem"):
            category = "file"
        elif method in JS_HTTP and receiver in JS_NETWORK_CALLEES:
            category = "network"
        elif method == "fetch" and receiver is None:
            category = "network"
        elif method in JS_SQL and receiver is not None:
            category = "sql"
        if category:
            out.append(SinkHit(line, name, category, sanitized))
    return out


def sink_hits(code, language):
    if language == "python":
        return sinks_in_python(code)
    if language in ("javascript", "typescript"):
        return sinks_in_js(code)
    return None


def sink_functions(code, language, extract_at):
    """[(Function, threat, [SinkHit])] for each function that reaches a sink.

    `extract_at` is passed in rather than imported so this module stays testable on its own and the
    function-boundary logic has exactly one home (funcextract)."""
    hits = sink_hits(code, language)
    if not hits:
        return []
    by_function = {}
    for hit in hits:
        threat = SINK_THREAT.get(hit.category)
        if not threat:
            continue
        func = extract_at(code, language, hit.line)
        if func is None:
            continue
        key = (func.start, func.end, threat)
        if key not in by_function:
            by_function[key] = (func, threat, [])
        by_function[key][2].append(hit)
    return [by_function[k] for k in sorted(by_function)]
