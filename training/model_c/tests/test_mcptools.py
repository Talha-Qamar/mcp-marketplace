"""Tests for the MCP source reader.

Two kinds here. Most check extraction against source shaped like a real MCP server. The last class
is different: it reads the two analyzers' own sink tables and fails if this module has drifted from
them, so a sink added by Talha or Muhammad cannot quietly stop producing hard negatives.
"""
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parents[1]
sys.path.insert(0, str(HERE))

import funcextract as fx
import mcptools as mt


PY_SERVER = '''\
from mcp.server.fastmcp import FastMCP
import subprocess, shlex

mcp = FastMCP("files")


@mcp.tool()
def read_file(path: str, encoding: str = "utf-8") -> str:
    """Read a text file from the workspace.

    Args:
        path: Path to the file, relative to the workspace root.
        encoding: Character encoding to decode with.

    Returns:
        The file contents.
    """
    with open(path) as fh:
        return fh.read()


@mcp.tool(name="run_command", description="Run an allow-listed shell command.")
async def _run(cmd: str, ctx=None):
    return subprocess.run(shlex.split(cmd), capture_output=True)


def not_a_tool(x):
    return subprocess.run(x, shell=True)
'''


class TestPythonTools(unittest.TestCase):
    def setUp(self):
        self.tools = {t.name: t for t in mt.tools_in_python(PY_SERVER)}

    def test_both_tools_are_found_and_the_plain_function_is_not(self):
        self.assertEqual(set(self.tools), {"read_file", "run_command"})

    def test_docstring_becomes_the_description(self):
        self.assertTrue(self.tools["read_file"].description.startswith(
            "Read a text file from the workspace."))

    def test_decorator_keywords_win_over_the_function_name_and_docstring(self):
        t = self.tools["run_command"]
        self.assertEqual(t.name, "run_command")
        self.assertEqual(t.description, "Run an allow-listed shell command.")

    def test_parameter_descriptions_come_out_of_the_args_section(self):
        got = self.tools["read_file"].param_descriptions
        self.assertEqual(len(got), 2)
        self.assertTrue(got[0].startswith("path: Path to the file"))
        self.assertTrue(got[1].startswith("encoding: Character encoding"))

    def test_returns_section_does_not_leak_into_the_parameters(self):
        joined = " ".join(self.tools["read_file"].param_descriptions)
        self.assertNotIn("The file contents", joined)

    def test_plumbing_parameters_are_dropped(self):
        self.assertEqual(self.tools["run_command"].params, ["cmd"])

    def test_low_level_tool_objects_are_found_too(self):
        code = ('import mcp.types as types\n'
                'TOOLS = [types.Tool(name="ping", description="Check the server is alive.",\n'
                '                    inputSchema={"type": "object"})]\n')
        got = mt.tools_in_python(code)
        self.assertEqual([t.name for t in got], ["ping"])
        self.assertEqual(got[0].description, "Check the server is alive.")

    def test_unparseable_file_returns_none(self):
        self.assertIsNone(mt.tools_in_python("def f(:\n"))


TS_SERVER = '''\
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import * as fs from "fs/promises";

const server = new McpServer({ name: "files", version: "1.0.0" });

server.tool("read_file", "Read a text file from the workspace.", {
  path: z.string().describe("Path to the file"),
}, async ({ path }) => {
  return await fs.readFile(path, "utf8");
});

server.registerTool("run_command", {
  description: "Run an allow-listed shell command. Don't pass user text directly.",
  inputSchema: {
    cmd: { type: "string", description: "The command to run" },
    cwd: { type: "string", description: "Working directory" },
  },
}, async ({ cmd }) => cp.execSync(cmd));

const LEGACY = [
  {
    name: "list_dir",
    title: "List directory",
    description: "List the entries of a directory.",
    inputSchema: { type: "object", properties: { dir: { type: "string", description: "Which directory" } } },
  },
];
'''


class TestJsTools(unittest.TestCase):
    def setUp(self):
        self.tools = {t.name: t for t in mt.tools_in_js(TS_SERVER)}

    def test_all_three_declaration_shapes_are_found(self):
        self.assertEqual(set(self.tools), {"read_file", "run_command", "list_dir"})

    def test_positional_description(self):
        self.assertEqual(self.tools["read_file"].description,
                         "Read a text file from the workspace.")

    def test_description_inside_an_options_object(self):
        self.assertIn("allow-listed", self.tools["run_command"].description)

    def test_an_apostrophe_in_a_double_quoted_description_survives(self):
        # A regex that stops at the first quote character would truncate here, and the row would
        # silently lose the rest of the description.
        self.assertIn("Don't pass user text directly.", self.tools["run_command"].description)

    def test_parameter_descriptions_are_named(self):
        got = self.tools["run_command"].param_descriptions
        self.assertIn("cmd: The command to run", got)
        self.assertIn("cwd: Working directory", got)

    def test_title_between_name_and_description_does_not_break_the_match(self):
        self.assertEqual(self.tools["list_dir"].description, "List the entries of a directory.")

    def test_a_name_with_no_description_is_not_a_tool(self):
        # `new McpServer({ name: "files", version: ... })` has a name but no description.
        self.assertNotIn("files", self.tools)

    def test_template_literal_description_spanning_lines(self):
        code = ('server.tool("summarise", `Summarise a document.\n'
                'Handles long inputs.`, {}, h);\n')
        got = mt.tools_in_js(code)
        self.assertEqual(len(got), 1)
        self.assertIn("Handles long inputs.", got[0].description)

    def test_zod_parameters_are_found_in_the_read_file_tool(self):
        self.assertEqual(self.tools["read_file"].params, ["path"])
        self.assertEqual(self.tools["read_file"].param_descriptions, ["path: Path to the file"])


class TestPositionalZodSchema(unittest.TestCase):
    """The SDK's documented form passes the schema as a bare third argument, behind no key at all.

    Found on the project's own `db-helper` demo server: `query_db` reported zero parameters because
    the extractor only looked for an `inputSchema:` key. Parameter descriptions are where a real
    poisoning payload usually hides, so losing them loses most of the signal.
    """

    CODE = '''\
server.tool(
  "query_db",
  "Look up notes by exact title.",
  {
    title: z.string().describe("Exact note title"),
    limit: z.number().int().max(100).describe("Maximum rows to return"),
    mode: z.enum(["exact", "prefix"]).describe("How to match the title"),
    quiet: z.boolean(),
  },
  async ({ title, limit }) => run(title, limit)
);
'''

    def setUp(self):
        got = mt.tools_in_js(self.CODE)
        self.assertEqual(len(got), 1, got)
        self.tool = got[0]

    def test_all_parameter_names_are_found_including_the_undescribed_one(self):
        self.assertEqual(self.tool.params, ["title", "limit", "mode", "quiet"])

    def test_each_description_goes_to_its_own_parameter(self):
        self.assertEqual(self.tool.param_descriptions, [
            "title: Exact note title",
            "limit: Maximum rows to return",
            "mode: How to match the title",
        ])

    def test_a_comma_inside_the_value_does_not_cut_the_search_short(self):
        # `z.enum(["exact", "prefix"])` holds a comma; stopping at the first one would drop `mode`.
        self.assertIn("mode: How to match the title", self.tool.param_descriptions)

    def test_the_handler_body_is_not_mistaken_for_a_schema(self):
        self.assertNotIn("run", self.tool.params)


class TestJsStringParser(unittest.TestCase):
    def test_escaped_quote(self):
        self.assertEqual(mt.parse_js_string(r'"a\"b"', 0)[0], 'a"b')

    def test_escaped_newline_becomes_a_newline(self):
        self.assertEqual(mt.parse_js_string(r'"a\nb"', 0)[0], "a\nb")

    def test_backslash_before_the_closing_quote(self):
        self.assertEqual(mt.parse_js_string(r'"a\\"', 0)[0], "a\\")

    def test_unterminated_single_line_string_is_refused(self):
        self.assertIsNone(mt.parse_js_string('"abc\ndef"', 0))

    def test_backtick_may_span_lines(self):
        self.assertEqual(mt.parse_js_string("`a\nb`", 0)[0], "a\nb")

    def test_not_a_string_returns_none(self):
        self.assertIsNone(mt.parse_js_string("abc", 0))

    def test_end_index_points_past_the_closing_quote(self):
        value, end = mt.parse_js_string('"ab", next', 0)
        self.assertEqual(value, "ab")
        self.assertEqual('"ab"', '"ab"')
        self.assertEqual(end, 4)


class TestPythonSinks(unittest.TestCase):
    def test_each_family_is_recognised(self):
        code = ("import os, subprocess, pickle, requests, yaml\n"
                "def f(a):\n"
                "    os.system(a)\n"
                "    pickle.loads(a)\n"
                "    requests.get(a)\n"
                "    open(a)\n"
                "    eval(a)\n")
        cats = {h.category for h in mt.sinks_in_python(code)}
        self.assertEqual(cats, {"shell", "deserialize", "network", "file", "exec"})

    def test_a_method_sink_on_an_unresolvable_receiver(self):
        code = "def f(self, q):\n    self.conn.cursor().execute(q)\n"
        self.assertIn("sql", {h.category for h in mt.sinks_in_python(code)})

    def test_a_file_with_no_sinks(self):
        self.assertEqual(mt.sinks_in_python("def f(a):\n    return a + 1\n"), [])

    def test_a_sanitizer_in_the_file_is_recorded(self):
        code = "import shlex, subprocess\ndef f(c):\n    subprocess.run(shlex.quote(c), shell=True)\n"
        hits = mt.sinks_in_python(code)
        self.assertTrue(hits)
        self.assertTrue(all(h.sanitized for h in hits))

    def test_every_category_in_the_analyzer_table_maps_to_a_threat(self):
        cfg = mt.python_tables()
        for spec in list(cfg.SINKS.values()) + list(cfg.METHOD_SINKS.values()):
            category = spec[0].value if hasattr(spec[0], "value") else str(spec[0])
            self.assertIn(category, mt.SINK_THREAT, category)


class TestJsSinks(unittest.TestCase):
    def test_each_family_is_recognised(self):
        code = ("const r1 = cp.execSync(cmd);\n"
                "const r2 = await fs.readFile(p);\n"
                "const r3 = await fetch(url);\n"
                "const r4 = eval(src);\n"
                "const r5 = await db.query(sql);\n")
        cats = {h.category for h in mt.sinks_in_js(code)}
        self.assertEqual(cats, {"shell", "file", "network", "exec", "sql"})

    def test_a_plain_function_call_is_not_a_sink(self):
        self.assertEqual(mt.sinks_in_js("const x = helper(a);\nconst y = compute(b);\n"), [])

    def test_line_numbers_are_reported(self):
        code = "const a = 1;\nconst b = 2;\nconst c = eval(x);\n"
        self.assertEqual(mt.sinks_in_js(code)[0].line, 3)


class TestSinkFunctions(unittest.TestCase):
    def test_the_enclosing_function_is_returned_with_its_threat(self):
        got = mt.sink_functions(PY_SERVER, "python", fx.extract_at)
        pairs = {(f.name, threat) for f, threat, _ in got}
        self.assertIn(("read_file", "path_traversal"), pairs)
        self.assertIn(("_run", "command_injection"), pairs)
        self.assertIn(("not_a_tool", "command_injection"), pairs)

    def test_a_sink_outside_any_function_is_skipped(self):
        got = mt.sink_functions("import os\nos.system('ls')\n", "python", fx.extract_at)
        self.assertEqual(got, [])

    def test_two_threats_in_one_function_give_two_entries(self):
        code = ("import os, requests\n"
                "def f(a):\n"
                "    os.system(a)\n"
                "    requests.get(a)\n")
        got = mt.sink_functions(code, "python", fx.extract_at)
        self.assertEqual({threat for _, threat, _ in got}, {"command_injection", "ssrf"})


class TestTablesStayInSyncWithTheAnalyzers(unittest.TestCase):
    """The Python table is imported, so it cannot drift. The JS one is transcribed, so it can.

    These read `src/mcpsecure/analyzers/builtin/ts_taint.js` -- a file this branch must not edit --
    and fail if it has moved on. Failing here is the intended outcome of someone else improving
    their analyzer: it is a prompt to re-sync, not a bug in their change.
    """

    @classmethod
    def setUpClass(cls):
        cls.js = (REPO / "src" / "mcpsecure" / "analyzers" / "builtin" / "ts_taint.js").read_text(
            encoding="utf-8")

    def js_set(self, name):
        m = re.search(r"const\s+" + name + r"\s*=\s*new Set\(\[(.*?)\]\)", self.js, re.S)
        self.assertIsNotNone(m, f"{name} not found in ts_taint.js")
        return set(re.findall(r"'([^']+)'", m.group(1)))

    def test_the_threat_map_matches(self):
        m = re.search(r"const THREAT\s*=\s*\{(.*?)\n\};", self.js, re.S)
        self.assertIsNotNone(m)
        theirs = dict(re.findall(r"(\w+)\s*:\s*\['([\w_]+)'", m.group(1)))
        for category, threat in theirs.items():
            self.assertEqual(mt.SINK_THREAT.get(category), threat,
                             f"ts_taint.js maps {category} -> {threat}")

    def test_sql_methods_match(self):
        self.assertEqual(self.js_set("SQL_METHODS"), mt.JS_SQL)

    def test_http_methods_match(self):
        self.assertEqual(self.js_set("HTTP_METHODS"), mt.JS_HTTP)

    def test_every_fs_path_function_is_covered(self):
        theirs = self.js_set("FS_PATH_FNS") | self.js_set("FS_TWO_PATHS")
        self.assertFalse(theirs - mt.JS_FS_PATH, theirs - mt.JS_FS_PATH)

    def test_the_python_table_is_the_analyzer_s_own(self):
        cfg = mt.python_tables()
        path = Path(cfg.__file__).resolve()
        self.assertTrue(str(path).endswith(str(Path("ast_taint") / "config.py")), path)
        self.assertIn("os.system", cfg.SINKS)


if __name__ == "__main__":
    unittest.main()
