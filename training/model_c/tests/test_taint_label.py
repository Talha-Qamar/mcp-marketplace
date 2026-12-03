"""Tests for the measured labelling of hard negatives.

The whole point of this module is that the label stops being an assumption, so the tests are mostly
about the cases where the assumption would have been wrong: a genuinely exploitable function that
would otherwise have been labelled "safe", and the import context whose absence makes every row look
clean.

Each Python case is written as (imports, function) and the source is their concatenation, so the
span handed to the analyzer is exactly the function's own extent. That matters -- see
`test_a_span_that_excludes_the_sink_reports_not_reachable`, which is the mistake these tests made
first.
"""
import shutil
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(HERE))

import taint_label as tl

HAS_NODE = shutil.which("node") is not None


class TestLocate(unittest.TestCase):
    WHOLE = "import os\n\n\ndef a():\n    pass\n\n\ndef b(cmd):\n    return os.system(cmd)\n"

    def test_finds_the_exact_line_span(self):
        self.assertEqual(tl.locate(self.WHOLE, "def b(cmd):\n    return os.system(cmd)"), (8, 9))

    def test_finds_a_single_line(self):
        self.assertEqual(tl.locate(self.WHOLE, "import os"), (1, 1))

    def test_a_snippet_that_is_not_there(self):
        self.assertIsNone(tl.locate(self.WHOLE, "def c():\n    pass"))

    def test_a_snippet_longer_than_the_file(self):
        self.assertIsNone(tl.locate("def a():\n    pass\n", "a\nb\nc\nd\ne\n"))

    def test_a_repeated_first_line_does_not_match_the_wrong_block(self):
        whole = "def f(x):\n    return 1\n\ndef f(x):\n    return 2\n"
        self.assertEqual(tl.locate(whole, "def f(x):\n    return 2"), (4, 5))

    def test_empty_inputs(self):
        self.assertIsNone(tl.locate("", "x"))
        self.assertIsNone(tl.locate("x", ""))


class TestBranchAndPath(unittest.TestCase):
    def test_a_blob_url(self):
        self.assertEqual(
            tl.branch_and_path("https://github.com/acme/widget/blob/main/src/server.py"),
            ("main", "src/server.py"))

    def test_a_nested_path(self):
        branch, path = tl.branch_and_path(
            "https://github.com/a/b/blob/release-2.x/packages/core/src/index.ts")
        self.assertEqual(branch, "release-2.x")
        self.assertEqual(path, "packages/core/src/index.ts")

    def test_not_a_blob_url(self):
        self.assertEqual(tl.branch_and_path("https://example.com/x"), (None, None))
        self.assertEqual(tl.branch_and_path(None), (None, None))


class TestPythonVerdict(unittest.TestCase):
    def verdict(self, imports, function):
        """Analyse `imports + function`, with the span set to the function's own extent."""
        source = imports + function
        span = tl.locate(source, function.rstrip("\n"))
        self.assertIsNotNone(span, function)
        return tl.python_verdict(source, *span)

    EXPLOITABLE_FN = ('@mcp.tool()\n'
                      'def run(cmd: str):\n'
                      '    """Run."""\n'
                      '    return os.system(cmd)\n')

    def test_a_genuinely_exploitable_function_is_not_called_safe(self):
        # The case this module exists for. The old rule labelled this 0, which would have taught
        # Model C to approve exactly what it is for.
        verdict, detail = self.verdict("import os\n", self.EXPLOITABLE_FN)
        self.assertEqual(verdict, tl.EXPLOITABLE)
        self.assertEqual(detail["hits"][0]["source_param"], "cmd")
        self.assertNotIn(verdict, tl.HARD_NEGATIVE)

    def test_a_sanitized_function_is_a_hard_negative(self):
        verdict, detail = self.verdict(
            "import subprocess, shlex\n",
            '@mcp.tool()\n'
            'def run(cmd: str):\n'
            '    """Run."""\n'
            '    return subprocess.run(shlex.quote(cmd), shell=True)\n')
        self.assertEqual(verdict, tl.SANITIZED)
        self.assertIn(verdict, tl.HARD_NEGATIVE)
        self.assertTrue(detail["hits"][0]["sanitized"])

    def test_literal_arguments_are_not_reachable(self):
        verdict, _ = self.verdict(
            "import os\n",
            '@mcp.tool()\n'
            'def status(verbose: bool = False):\n'
            '    """S."""\n'
            "    return os.system('uptime')\n")
        self.assertEqual(verdict, tl.NOT_REACHABLE)

    def test_a_parameterized_query_is_not_reachable(self):
        # The mitigation pattern NOTES_phase3a.md lists first, and the analyzer gets it right.
        verdict, _ = self.verdict(
            "", "def q(conn, title):\n"
                "    return conn.execute('SELECT * FROM n WHERE t = ?', (title,))\n")
        self.assertEqual(verdict, tl.NOT_REACHABLE)

    def test_a_built_query_is_exploitable(self):
        verdict, _ = self.verdict(
            "", "def q(conn, title):\n"
                "    return conn.execute('SELECT * FROM n WHERE t = ' + title)\n")
        self.assertEqual(verdict, tl.EXPLOITABLE)

    def test_only_hits_inside_the_span_count(self):
        # The file holds a second, vulnerable handler. Its problem is not this row's.
        src = ("import os\n"
               "def safe(n):\n"
               "    return os.system('uptime')\n"
               "def unsafe(cmd):\n"
               "    return os.system(cmd)\n")
        safe = tl.locate(src, "def safe(n):\n    return os.system('uptime')")
        unsafe = tl.locate(src, "def unsafe(cmd):\n    return os.system(cmd)")
        self.assertEqual(tl.python_verdict(src, *safe)[0], tl.NOT_REACHABLE)
        self.assertEqual(tl.python_verdict(src, *unsafe)[0], tl.EXPLOITABLE)

    def test_a_span_that_excludes_the_sink_reports_not_reachable(self):
        # The mistake these tests made first: a one-line span covering only `def f(...):` leaves
        # the sink on the next line outside it, and the row reads clean. Correct for the span
        # given -- and the reason callers must pass the function's whole extent.
        src = "import os\ndef run(cmd):\n    return os.system(cmd)\n"
        self.assertEqual(tl.python_verdict(src, 2, 2)[0], tl.NOT_REACHABLE)
        self.assertEqual(tl.python_verdict(src, 2, 3)[0], tl.EXPLOITABLE)

    def test_a_parse_failure_is_an_error_not_a_clean_bill_of_health(self):
        verdict, _ = tl.python_verdict("def f(:\n  pass\n", 1, 2)
        self.assertEqual(verdict, tl.ERROR)
        self.assertNotIn(verdict, tl.HARD_NEGATIVE)


class TestImportContextMatters(unittest.TestCase):
    """Why whole files go in, not functions.

    Measured: with the import present the Python analyzer resolves an aliased sink and reports it;
    without it the same code comes back clean. That false clean lands on exactly the rows that
    matter most, which is why whole-file analysis plus `locate` exists instead of analysing the
    extracted snippet on its own.
    """

    FUNC = "def run(cmd):\n    return sp.run(cmd, shell=True)\n"

    def test_an_aliased_sink_is_found_with_the_import(self):
        src = "import subprocess as sp\n" + self.FUNC
        span = tl.locate(src, self.FUNC.rstrip("\n"))
        self.assertEqual(tl.python_verdict(src, *span)[0], tl.EXPLOITABLE)

    def test_and_missed_without_it(self):
        self.assertEqual(tl.python_verdict(self.FUNC, 1, 2)[0], tl.NOT_REACHABLE)


@unittest.skipUnless(HAS_NODE, "node is not on PATH")
class TestJsVerdict(unittest.TestCase):
    def ask(self, content, language="javascript", function="runCmd"):
        got = tl.js_verdicts([{"id": "r1", "path": "src/i.js", "language": language,
                               "content": content, "start_line": 1,
                               "end_line": content.count("\n") + 1, "function": function}])
        self.assertIn("r1", got, got)
        return got["r1"]

    def test_an_exploitable_handler(self):
        verdict, _ = self.ask('const cp = require("child_process");\n'
                              "async function runCmd(cmd) {\n"
                              "  return cp.execSync(cmd);\n"
                              "}\n")
        self.assertEqual(verdict, tl.EXPLOITABLE)

    def test_execfile_with_an_array_and_shell_false_is_not_reachable(self):
        # The mitigation pattern from NOTES_phase3a.md.
        verdict, _ = self.ask('const cp = require("child_process");\n'
                              "async function runCmd(cmd) {\n"
                              '  return cp.execFileSync("ls", [cmd], { shell: false });\n'
                              "}\n")
        self.assertEqual(verdict, tl.NOT_REACHABLE)

    def test_a_literal_path_is_not_reachable(self):
        verdict, _ = self.ask('const fs = require("fs");\n'
                              "async function readMotd(n) {\n"
                              '  return fs.readFileSync("/etc/motd");\n'
                              "}\n", function="readMotd")
        self.assertEqual(verdict, tl.NOT_REACHABLE)

    def test_without_the_require_the_sink_is_invisible(self):
        # The bug that made whole-file analysis necessary: the same code with no import reads clean.
        verdict, _ = self.ask("async function runCmd(cmd) {\n"
                              "  return cp.execSync(cmd);\n"
                              "}\n")
        self.assertEqual(verdict, tl.NOT_REACHABLE)

    def test_a_batch_gets_one_verdict_per_row(self):
        rows = []
        for i in range(5):
            rows.append({"id": f"r{i}", "path": "src/i.js", "language": "javascript",
                         "content": 'const cp = require("child_process");\n'
                                    f"async function f{i}(cmd) {{\n"
                                    "  return cp.execSync(cmd);\n}\n",
                         "start_line": 1, "end_line": 4, "function": f"f{i}"})
        got = tl.js_verdicts(rows)
        self.assertEqual(len(got), 5)
        self.assertTrue(all(v[0] == tl.EXPLOITABLE for v in got.values()), got)

    def test_an_empty_batch_costs_nothing(self):
        self.assertEqual(tl.js_verdicts([]), {})


class TestVerdictPolicy(unittest.TestCase):
    def test_only_the_two_safe_verdicts_become_hard_negatives(self):
        self.assertEqual(set(tl.HARD_NEGATIVE), {tl.NOT_REACHABLE, tl.SANITIZED})

    def test_an_exploitable_row_is_neither_label(self):
        # Labelling it 0 teaches Model C to approve real vulnerabilities; labelling it 1 asserts a
        # vulnerability nobody confirmed. It is excluded and counted.
        for verdict in (tl.EXPLOITABLE, tl.UNKNOWN, tl.ERROR):
            self.assertNotIn(verdict, tl.HARD_NEGATIVE)


if __name__ == "__main__":
    unittest.main()
