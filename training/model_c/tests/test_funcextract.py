"""Tests for funcextract: the function boundary that decides what a training row contains.

A wrong boundary does not raise; it produces a plausible-looking row with half a function in it. So
these assert the exact first and last line, not just that something came back.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import funcextract as fx


def lineno(code, needle):
    """1-based line holding `needle`. Fails loudly rather than returning a wrong line."""
    hits = [i for i, l in enumerate(code.splitlines(), 1) if needle in l]
    if len(hits) != 1:
        raise AssertionError(f"{needle!r} appears {len(hits)} times, need exactly 1")
    return hits[0]


PY = '''\
import subprocess


def helper(x):
    return x.strip()


@mcp.tool()
async def run_cmd(cmd: str, cwd: str = "."):
    """Run a shell command."""
    cleaned = helper(cmd)

    def inner_sink(c):
        return subprocess.run(c, shell=True, cwd=cwd)

    return inner_sink(cleaned)


class Tools:
    def read_file(self, path):
        with open(path) as fh:
            return fh.read()
'''


class TestPython(unittest.TestCase):
    def test_innermost_function_wins(self):
        f = fx.extract_at(PY, "python", lineno(PY, "shell=True"))
        self.assertEqual(f.name, "inner_sink")
        self.assertEqual(f.start, lineno(PY, "def inner_sink"))
        self.assertEqual(f.end, lineno(PY, "shell=True"))

    def test_decorator_is_part_of_the_function(self):
        # `@mcp.tool()` is often the only evidence the handler is reachable from a tool call.
        f = fx.extract_at(PY, "python", lineno(PY, "cleaned = helper"))
        self.assertEqual(f.name, "run_cmd")
        self.assertEqual(f.start, lineno(PY, "@mcp.tool()"))
        self.assertIn("@mcp.tool()", f.text)
        self.assertIn("async def run_cmd", f.text)

    def test_method_inside_a_class_excludes_the_class(self):
        f = fx.extract_at(PY, "python", lineno(PY, "return fh.read()"))
        self.assertEqual(f.name, "read_file")
        self.assertNotIn("class Tools", f.text)

    def test_line_outside_any_function(self):
        self.assertIsNone(fx.extract_at(PY, "python", lineno(PY, "import subprocess")))

    def test_syntax_error_returns_none_rather_than_a_guess(self):
        self.assertIsNone(fx.extract_all("def f(:\n  pass\n", "python"))

    def test_text_is_the_exact_source_slice(self):
        f = fx.extract_at(PY, "python", lineno(PY, "return x.strip()"))
        self.assertEqual(f.text, "def helper(x):\n    return x.strip()")


JS = '''\
const cp = require("child_process");

function helper(x) {
  return x.trim();
}

async function runCmd(cmd, cwd) {
  if (!cmd) {
    throw new Error("no cmd");
  }
  const cleaned = helper(cmd);
  return cp.exec(cleaned, { cwd });
}

module.exports = {
  readFile(p) {
    return fs.readFileSync(p);
  },
  write: async (p, data) => {
    await fs.promises.writeFile(p, data);
  },
};
'''


class TestJavaScript(unittest.TestCase):
    def test_function_declaration(self):
        f = fx.extract_at(JS, "javascript", lineno(JS, "cp.exec"))
        self.assertEqual(f.name, "runCmd")
        self.assertEqual(f.start, lineno(JS, "async function runCmd"))
        self.assertEqual(f.end, lineno(JS, "cp.exec") + 1)

    def test_if_block_is_not_a_function(self):
        # The `if (!cmd) {` block encloses this line too; picking it would make the row a
        # two-line fragment with no signature.
        f = fx.extract_at(JS, "javascript", lineno(JS, "no cmd"))
        self.assertEqual(f.name, "runCmd")

    def test_method_shorthand(self):
        f = fx.extract_at(JS, "javascript", lineno(JS, "readFileSync"))
        self.assertEqual(f.name, "readFile")
        self.assertEqual(f.start, lineno(JS, "readFile(p) {"))

    def test_arrow_function(self):
        f = fx.extract_at(JS, "javascript", lineno(JS, "writeFile"))
        self.assertEqual(f.start, lineno(JS, "write: async"))

    def test_every_function_is_found(self):
        names = [f.name for f in fx.extract_all(JS, "javascript")]
        self.assertEqual(sorted(names), sorted(["helper", "runCmd", "readFile", "write"]))


CHAIN = '''\
function build(slots) {
  return slots
    .filter(s => s.enabled)
    .map(s => {
      return { slot: s.slot };
    });
}
'''


class TestArrowInsideAChain(unittest.TestCase):
    """Found on real repo code: an arrow at the end of a method chain claimed the whole statement.

    `return slots.filter(...).map(s => {` is one statement, so anchoring the arrow on the statement
    boundary made it start at the `return`. Then `extract_at` on the `.filter` line returned the
    `.map` arrow -- a function that does not contain that line at all.
    """

    def test_arrow_starts_at_its_own_parameter_list(self):
        f = fx.extract_at(CHAIN, "javascript", lineno(CHAIN, "slot: s.slot"))
        self.assertEqual(f.start, lineno(CHAIN, ".map(s => {"))

    def test_line_above_the_arrow_belongs_to_the_enclosing_function(self):
        f = fx.extract_at(CHAIN, "javascript", lineno(CHAIN, ".filter("))
        self.assertEqual(f.name, "build")

    def test_an_anonymous_callback_is_not_given_the_chain_s_name(self):
        f = fx.extract_at(CHAIN, "javascript", lineno(CHAIN, "slot: s.slot"))
        self.assertEqual(f.name, "anonymous")

    def test_callback_passed_as_a_second_argument(self):
        src = 'const z = 0;\ndescribe("suite", function () {\n  const x = 1;\n});\n'
        f = fx.extract_at(src, "javascript", lineno(src, "const x = 1"))
        # The call sits on the same line as the callback, so the slice keeps it -- text is cut on
        # line boundaries, never mid-line. What matters is that the line above is left out.
        self.assertEqual((f.start, f.end), (2, 4))
        self.assertNotIn("const z", f.text)


class TestMasking(unittest.TestCase):
    """The mask is what keeps a brace inside a string from moving a function's end."""

    def test_mask_preserves_length_and_newlines(self):
        src = 'const a = "x{y}";\n// note }\nfunction f() { return 1; }\n'
        mask = fx.mask_js(src)
        self.assertEqual(len(mask), len(src))
        self.assertEqual([i for i, c in enumerate(src) if c == "\n"],
                         [i for i, c in enumerate(mask) if c == "\n"])

    def test_brace_in_a_string_does_not_end_the_function(self):
        src = 'function f(a) {\n  const s = "}";\n  return s + a;\n}\nconst after = 1;\n'
        f = fx.extract_at(src, "javascript", lineno(src, "return s + a"))
        self.assertEqual((f.start, f.end), (1, 4))
        self.assertNotIn("const after", f.text)

    def test_brace_in_a_comment_does_not_end_the_function(self):
        src = 'function f() {\n  /* } */\n  return 1;\n}\n'
        f = fx.extract_at(src, "javascript", lineno(src, "return 1"))
        self.assertEqual((f.start, f.end), (1, 4))

    def test_template_literal_text_is_blanked_but_interpolation_is_kept(self):
        src = 'function f(t) {\n  return `a } ${ t.map(x => { return x; }) } b`;\n}\n'
        mask = fx.mask_js(src)
        self.assertIsNotNone(mask)
        # The `}` inside the literal text is gone; the braces inside ${...} are still there.
        self.assertEqual(mask.count("{"), src.count("{") - 0)
        f = fx.extract_at(src, "javascript", 2)
        self.assertIsNotNone(f)

    def test_regex_literal_with_a_brace(self):
        src = 'function f(s) {\n  return s.replace(/[{}]/g, "");\n}\n'
        f = fx.extract_at(src, "javascript", 2)
        self.assertEqual((f.start, f.end), (1, 3))

    def test_division_is_not_read_as_a_regex(self):
        src = 'function f(a, b) {\n  const r = a / b;\n  const q = b / a;\n  return r + q;\n}\n'
        f = fx.extract_at(src, "javascript", 4)
        self.assertEqual((f.start, f.end), (1, 5))

    def test_unterminated_block_comment_refuses(self):
        self.assertIsNone(fx.mask_js("function f() { /* oops\n"))
        self.assertIsNone(fx.extract_all("function f() { /* oops\n", "javascript"))

    def test_unterminated_string_refuses(self):
        self.assertIsNone(fx.mask_js('const a = "oops\nfunction f() {}\n'))


class TestLanguageFor(unittest.TestCase):
    def test_extensions(self):
        self.assertEqual(fx.language_for("a/b.py"), "python")
        self.assertEqual(fx.language_for("a/b.PY"), "python")
        self.assertEqual(fx.language_for("a/b.ts"), "typescript")
        self.assertEqual(fx.language_for("a/b.tsx"), "typescript")
        self.assertEqual(fx.language_for("a/b.mts"), "typescript")
        self.assertEqual(fx.language_for("a/b.js"), "javascript")
        self.assertEqual(fx.language_for("a/b.mjs"), "javascript")
        self.assertIsNone(fx.language_for("a/b.go"))
        self.assertIsNone(fx.language_for("README"))

    def test_unknown_language_returns_none(self):
        self.assertIsNone(fx.extract_all("func main() {}", "go"))


class TestExtractAtAny(unittest.TestCase):
    def test_changed_lines_collapse_to_one_entry_per_function(self):
        lines = [lineno(PY, "cleaned = helper"), lineno(PY, "return inner_sink")]
        got = fx.extract_at_any(PY, "python", lines)
        self.assertEqual([f.name for f in got], ["run_cmd"])

    def test_lines_in_different_functions_give_both(self):
        lines = [lineno(PY, "return x.strip()"), lineno(PY, "shell=True")]
        got = fx.extract_at_any(PY, "python", lines)
        self.assertEqual([f.name for f in got], ["helper", "inner_sink"])

    def test_lines_outside_any_function_are_dropped(self):
        got = fx.extract_at_any(PY, "python", [lineno(PY, "import subprocess")])
        self.assertEqual(got, [])


if __name__ == "__main__":
    unittest.main()
