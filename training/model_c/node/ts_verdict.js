// Ask the project's own TS taint analyzer whether tool input reaches a sink in one function.
//
// Two things this has to get right, both learned by getting them wrong first.
//
// **The whole file goes in, not the function.** The analyzer resolves `cp.execSync` to
// `child_process.execSync` through the file's `require`/`import`. Hand it a function on its own and
// `cp` is an unresolvable local, no sink is recognised, and every row comes back "not reachable" --
// a silent false clean on exactly the rows that matter most.
//
// **The entry point is supplied explicitly.** The analyzer starts only from tool handler entry
// points, and the function under test may not be registered as one in a way it can see. So the
// function's own line span is declared as a tool handler. That is not a trick: an upstream analyzer
// has already claimed this function is a handler for the threat in question, and the question here
// is whether tool input actually reaches the sink.
//
// stdin: one JSON object per line, {id, path, language, content, start_line, end_line, function}
// stdout: one JSON verdict per line, {id, verdict, detail}
//   not_reachable          nothing in the span is reached by tool input
//   sanitized              reached, but every hit passed a sanitizer
//   reachable_unsanitized  reached unsanitized -- looks genuinely exploitable
//   error                  the analyzer threw; the row is excluded rather than guessed at
const path = require('path');
const ANALYZER = path.resolve(__dirname, '../../../src/mcpsecure/analyzers/builtin/ts_taint.js');
const analyzer = require(ANALYZER);

function bundleFor(row) {
  const file = row.path || `handler.${row.language === 'typescript' ? 'ts' : 'js'}`;
  return {
    server: { name: 'candidate' },
    files: [{ path: file, content: row.content, language: row.language }],
    tools: [{
      tool_id: 'tool:candidate',
      name: row.function || 'handler',
      file,
      handler: { start_line: row.start_line, end_line: row.end_line },
      description: '',
      input_schema: { properties: {} },
    }],
  };
}

// A finding counts only if it sits inside the function we asked about. The file may hold twenty
// other handlers, and their problems are not this row's.
function inSpan(finding, row) {
  const loc = finding.location || {};
  const line = loc.line;
  if (typeof line === 'number') return line >= row.start_line && line <= row.end_line;
  const fn = loc.function || {};
  if (typeof fn.start_line === 'number') {
    return fn.start_line <= row.end_line && row.start_line <= fn.end_line;
  }
  return false;
}

let buf = '';
process.stdin.setEncoding('utf8');
process.stdin.on('data', (d) => { buf += d; });
process.stdin.on('end', async () => {
  for (const line of buf.split('\n')) {
    if (!line.trim()) continue;
    let row;
    try { row = JSON.parse(line); } catch (e) { continue; }
    let out;
    try {
      const res = await analyzer.analyze(bundleFor(row));
      const mine = (res.findings || []).filter((f) => inSpan(f, row));
      if (!mine.length) {
        out = { id: row.id, verdict: 'not_reachable', detail: { status: res.status } };
      } else {
        const sanitized = mine.every((f) => (f.details || {}).sanitized);
        out = {
          id: row.id,
          verdict: sanitized ? 'sanitized' : 'reachable_unsanitized',
          detail: {
            status: res.status,
            hits: mine.map((f) => ({
              threat: f.threat,
              severity: f.severity,
              sink: (f.details || {}).sink,
              sanitized: !!(f.details || {}).sanitized,
            })),
          },
        };
      }
    } catch (e) {
      out = { id: row.id, verdict: 'error', detail: String((e && e.message) || e).slice(0, 300) };
    }
    process.stdout.write(JSON.stringify(out) + '\n');
  }
});
