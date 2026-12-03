#!/usr/bin/env python3
"""Pull the function that encloses a given line out of a source file.

Model C's code examples are *functions*, not files and not diff hunks. A fix commit tells us which
lines changed; this turns that into the enclosing function in the parent commit (the vulnerable
version) and in the fix commit (the patched version). The pair is what makes the dataset honest: the
same function, one edit apart, opposite labels. If the boundary is wrong the row is quietly poisoned
-- half a function, or a function plus its neighbour -- and nothing downstream would notice, which is
why this is its own module with its own tests.

Python goes through `ast`, so it is exact. JS/TS has no parser in the standard library, so it is a
brace scan over a *masked* copy of the source: strings, template literals, regex literals and
comments are blanked to spaces of the same length. That keeps every offset aligned with the original
and stops a `{` inside a string from moving a function's end.

  extract_at(code, language, line)   -> Function | None    innermost function containing `line`
  extract_all(code, language)        -> [Function]         every function, outermost first
"""
import ast
import re
from collections import namedtuple

# start/end are 1-based and inclusive, matching the line numbers a diff reports.
Function = namedtuple("Function", "name start end text")

PY_EXT = {".py", ".pyi"}
JS_EXT = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}

# A `{` after one of these opens a block, not a function body.
JS_BLOCK_KEYWORDS = {"if", "for", "while", "switch", "catch", "with", "do", "else", "try",
                     "finally", "return", "typeof", "in", "of", "new", "delete", "void",
                     "case", "yield", "await"}

_IDENT_BEFORE_PAREN = re.compile(r"([A-Za-z_$][\w$]*)\s*$")
_NAME_IN_HEADER = re.compile(
    r"function\s*\*?\s*([A-Za-z_$][\w$]*)"
    r"|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*="
    r"|([A-Za-z_$][\w$]*)\s*[:=]\s*(?:async\s*)?(?:function|\()"
    r"|([A-Za-z_$][\w$]*)\s*\(")

_REGEX_OK_AFTER = re.compile(
    r"(^|[=(,:;!&|?{}\[+\-*%~^<>]|\b(?:return|typeof|case|in|of|do|else))\s*$")


def language_for(path):
    """Language name from a file path, or None for a file we do not parse."""
    p = str(path).lower()
    dot = p.rfind(".")
    ext = p[dot:] if dot != -1 else ""
    if ext in PY_EXT:
        return "python"
    if ext in JS_EXT:
        return "typescript" if ext.lstrip(".").startswith(("ts", "mts", "cts")) else "javascript"
    return None


# --------------------------------------------------------------------------- python

def _py_functions(code):
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError):
        return None
    lines = code.splitlines()
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        # Decorators belong to the function here: `@mcp.tool()` is often the only thing that says a
        # handler is reachable from a tool call at all.
        start = min([node.lineno] + [d.lineno for d in node.decorator_list])
        end = node.end_lineno
        if end is None or start > len(lines):
            continue
        found.append(Function(node.name, start, end, "\n".join(lines[start - 1:end])))
    found.sort(key=lambda f: (f.start, -f.end))
    return found


# ------------------------------------------------------------------------- js / ts

def mask_js(code):
    """Same-length copy of `code` with string, template, regex and comment bodies blanked.

    Length and newline positions are preserved exactly, so an index into the mask is an index into
    the original. Returns None on unterminated source: guessing where a string ends would silently
    move every brace after it."""
    out = list(code)
    i, n = 0, len(code)
    prev = ""

    def blank(a, b):
        for k in range(a, b):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = code.find("\n", i)
            j = n if j == -1 else j
            blank(i, j)
            i = j
            continue
        if c == "/" and nxt == "*":
            j = code.find("*/", i + 2)
            if j == -1:
                return None
            blank(i, j + 2)
            i = j + 2
            continue
        if c == '"' or c == "'":
            j = i + 1
            while j < n and code[j] != c:
                if code[j] == "\n":          # unterminated single-line string
                    return None
                j += 2 if code[j] == "\\" else 1
            if j >= n:
                return None
            blank(i + 1, j)
            prev, i = c, j + 1
            continue
        if c == "`":
            # Blank the literal text but leave ${...} alone: it is real code and may hold braces
            # that have to stay balanced.
            j = i + 1
            while j < n:
                if code[j] == "\\":
                    blank(j, j + 2)
                    j += 2
                    continue
                if code[j] == "`":
                    break
                if code[j] == "$" and code[j + 1:j + 2] == "{":
                    depth, k = 1, j + 2
                    while k < n and depth:
                        depth += {"{": 1, "}": -1}.get(code[k], 0)
                        k += 1
                    if depth:
                        return None
                    inner = mask_js(code[j + 2:k - 1])
                    if inner is None:
                        return None
                    out[j + 2:k - 1] = list(inner)
                    j = k
                    continue
                if out[j] != "\n":
                    out[j] = " "
                j += 1
            if j >= n:
                return None
            prev, i = "`", j + 1
            continue
        if c == "/" and _REGEX_OK_AFTER.search(prev):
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
                blank(i + 1, j)
                prev, i = "/", j + 1
                continue
        if not c.isspace():
            prev = (prev + c)[-16:]
        i += 1
    return "".join(out)


def _match_brace(mask, open_idx):
    depth, i, n = 0, open_idx, len(mask)
    while i < n:
        ch = mask[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return None


def _header_slice(mask, open_idx):
    """The text just before a `{`, back to the previous statement boundary."""
    start = open_idx
    while start > 0 and mask[start - 1] not in ";{}":
        start -= 1
    return mask[start:open_idx], start


def _is_function_header(header):
    """True if this `{` opens a function body rather than a plain block."""
    h = header.rstrip()
    if h.endswith("=>"):
        return True
    if not h.endswith(")"):
        return False
    # Walk back to the `(` this `)` closes, then look at the token in front of it.
    depth, i = 0, len(h) - 1
    while i >= 0:
        if h[i] == ")":
            depth += 1
        elif h[i] == "(":
            depth -= 1
            if depth == 0:
                break
        i -= 1
    if i < 0:
        return False
    before = h[:i]
    m = _IDENT_BEFORE_PAREN.search(before)
    if m:
        return m.group(1) not in JS_BLOCK_KEYWORDS
    # No identifier in front: `function () {`, `(a) => {` handled above, or an IIFE.
    return "function" in before


# The longest legal run of modifiers and names that may sit in front of a parameter list. Matched
# against successively shorter suffixes, so the first (leftmost) full match wins and anything it
# cannot explain -- `.map(`, `describe("x",` -- is left outside the function.
_FN_PREFIX = re.compile(r"""
    \s*
    (?: export \s+ )? (?: default \s+ )?
    (?: (?:const|let|var) \s+ [A-Za-z_$][\w$]* \s* = \s* )?
    (?: [A-Za-z_$][\w$]* \s* : \s* )?
    (?: (?:static|get|set|async|public|private|protected|readonly) \s+ )*
    (?: function \s* \*? \s* )?
    (?: [A-Za-z_$][\w$]* \s* )?
    (?: async \s* )?
    $""", re.X)


def _function_begin(mask, hstart, open_idx):
    """Where the function itself starts, inside the statement that holds it.

    The statement boundary is too coarse on its own: `return xs.filter(...).map(s => {` is one
    statement, so an arrow at its end would claim every line above it and `extract_at` would hand
    back the arrow for a line in the enclosing function. Anchor on the parameter list instead and
    walk left only over things that are genuinely part of the function."""
    stripped = mask[hstart:open_idx].rstrip()
    end = hstart + len(stripped)
    if stripped.endswith("=>"):
        p = end - 2
    elif stripped.endswith(")"):
        p = end
    else:
        return hstart

    i = p - 1
    while i >= hstart and mask[i] in " \t\r\n":
        i -= 1
    if i >= hstart and mask[i] == ")":
        depth = 0
        while i >= hstart:
            if mask[i] == ")":
                depth += 1
            elif mask[i] == "(":
                depth -= 1
                if depth == 0:
                    break
            i -= 1
        if i < hstart:
            return hstart
        params_at = i
    else:
        j = i
        while j >= hstart and (mask[j].isalnum() or mask[j] in "_$"):
            j -= 1
        if j == i:                      # no bare identifier either: `x => {` is the only other form
            return hstart
        params_at = j + 1

    pre = mask[hstart:params_at]
    for k in range(len(pre) + 1):
        if _FN_PREFIX.fullmatch(pre[k:]):
            return hstart + k
    return params_at


def _js_name(header):
    m = _NAME_IN_HEADER.search(header)
    if not m:
        return "anonymous"
    for g in m.groups():
        if g and g not in JS_BLOCK_KEYWORDS:
            return g
    return "anonymous"


def _line_index(text):
    starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            starts.append(i + 1)
    return starts


def _line_of(starts, idx):
    lo, hi = 0, len(starts) - 1
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if starts[mid] <= idx:
            lo = mid
        else:
            hi = mid - 1
    return lo + 1


def _js_functions(code):
    mask = mask_js(code)
    if mask is None:
        return None
    starts = _line_index(mask)
    lines = code.splitlines()
    found = []
    for i, ch in enumerate(mask):
        if ch != "{":
            continue
        header, hstart = _header_slice(mask, i)
        if not _is_function_header(header):
            continue
        close = _match_brace(mask, i)
        if close is None:
            continue
        # Start the text at the signature, not the brace, so the parameters are in the example.
        begin = _function_begin(mask, hstart, i)
        while begin < i and mask[begin] in " \t\r\n,":
            begin += 1
        s, e = _line_of(starts, begin), _line_of(starts, close)
        found.append(Function(_js_name(mask[begin:i]), s, e, "\n".join(lines[s - 1:e])))
    found.sort(key=lambda f: (f.start, -f.end))
    return found


# ---------------------------------------------------------------------------- api

def extract_all(code, language):
    """Every function in the file, outermost first. None if the file could not be parsed."""
    if not code:
        return None
    if language == "python":
        return _py_functions(code)
    if language in ("javascript", "typescript"):
        return _js_functions(code)
    return None


def extract_at(code, language, line):
    """The innermost function containing `line` (1-based), or None.

    Innermost matters: a vulnerable sink usually sits in a small helper nested inside a handler, and
    that helper is the evidence an analyzer would have pointed at."""
    functions = extract_all(code, language)
    if not functions:
        return None
    containing = [f for f in functions if f.start <= line <= f.end]
    if not containing:
        return None
    return min(containing, key=lambda f: f.end - f.start)


def extract_at_any(code, language, lines):
    """One entry per distinct enclosing function over `lines`, in file order."""
    seen, out = set(), []
    for ln in sorted(set(lines)):
        f = extract_at(code, language, ln)
        if f is None or (f.start, f.end) in seen:
            continue
        seen.add((f.start, f.end))
        out.append(f)
    return out
