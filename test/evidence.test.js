/**
 * evidence_files: the source behind a verdict for the side-by-side code view.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const { evidenceFiles } = require('../src/mcpsecure/engine');

const code = ['import os', '', '@mcp.tool()', 'def run(cmd: str):', '    return os.system(cmd)', ''].join('\n');
const finding = (id, line, extra = {}) => ({
  finding_id: id, threat: 'command_injection',
  location: { file: 'server.py', line, function: { name: 'run', start_line: 4, end_line: 5 } },
  details: { evidence_lines: [{ line, text: 'return os.system(cmd)' }] }, ...extra,
});

test('a counted finding marks its line; a low-score finding marks nothing', () => {
  const bundle = { files: [{ path: 'server.py', content: code }], tools: [] };
  const results = [{ slot: 'ast_taint', findings: [finding('a', 5)] }, { slot: 'model_b', findings: [finding('b', 4)] }];
  const decision = { effective_findings: [{ finding_id: 'a', effective_score: 1 }, { finding_id: 'b', effective_score: 0.25 }] };
  const [f, ...rest] = evidenceFiles(bundle, results, decision, 0.4);
  assert.equal(rest.length, 0);
  assert.equal(f.path, 'server.py');
  assert.equal(f.text, code);
  assert.equal(f.start_line, 1);
  assert.equal(f.truncated, false);
  assert.deepEqual(f.marks.map(m => [m.line, m.kind, m.slot, m.score]), [[5, 'flagged', 'ast_taint', 1]]);
});

test('a tool with a runtime description marks its handler for review', () => {
  const bundle = { files: [{ path: 'server.py', content: code }], tools: [{ name: 'run', file: 'server.py', handler: { start_line: 4 }, description_resolved: false }] };
  const [f] = evidenceFiles(bundle, [], { effective_findings: [] }, 0.4);
  assert.deepEqual(f.marks.map(m => [m.line, m.kind]), [[4, 'review']]);
});

test('no counted findings and no coverage gaps: no files', () => {
  const bundle = { files: [{ path: 'server.py', content: code }], tools: [{ name: 'run', file: 'server.py', description_resolved: true }] };
  assert.deepEqual(evidenceFiles(bundle, [], { effective_findings: [] }, 0.4), []);
});

test('a long file keeps a window around the marks', () => {
  const long = Array.from({ length: 5000 }, (_, i) => `x${i + 1} = ${i + 1}`).join('\n');
  const bundle = { files: [{ path: 'server.py', content: long }], tools: [] };
  const results = [{ slot: 'ast_taint', findings: [finding('a', 3000)] }];
  const [f] = evidenceFiles(bundle, results, { effective_findings: [{ finding_id: 'a', effective_score: 1 }] }, 0.4);
  assert.equal(f.truncated, true);
  assert.equal(f.total_lines, 5000);
  assert.ok(f.start_line <= 3000 && f.start_line + f.text.split('\n').length - 1 >= 3000);
  assert.equal(f.text.split('\n')[3000 - f.start_line], 'x3000 = 3000');
});

const groundTruth = require('../src/mcpsecure/ground_truth');

test('ground truth: a real server is matched by repository, subdirectory and commit', () => {
  const s = groundTruth.servers().find(x => x.key === 'BurtTheCoder__mcp-maigret@v1.0.12:vulnerable');
  assert.ok(s, 'real_demo.json has mcp-maigret v1.0.12');
  assert.equal(groundTruth.find({ repo_url: 'https://github.com/BurtTheCoder/mcp-maigret', subdir: null, commit_sha: s.commit }), s);
  assert.equal(groundTruth.find({ repo_url: 'https://github.com/someone/fork', subdir: null, commit_sha: s.commit }), null);
  assert.equal(groundTruth.find({ repo_url: s.repo, subdir: 'src', commit_sha: s.commit }), null);
});

test('ground truth: agreement and whether the flagged code is the code the fix changed', () => {
  const entry = {
    key: 'k', name: 'n', url: 'u', expected: 'NOT_PASS',
    label: { kind: 'vulnerable', threats: ['command_injection'], advisories: [] },
    fix_changed_lines: { 'src/index.ts': [99, 102] },
  };
  const results = [{ slot: 'ts_taint', findings: [
    { finding_id: 'in', threat: 'command_injection', location: { file: 'src/index.ts', line: 102, function: { name: 'execCommand', start_line: 99, end_line: 112 } } },
    { finding_id: 'out', threat: 'command_injection', location: { file: 'src/other.ts', line: 5 } },
    { finding_id: 'low', threat: 'path_traversal', location: { file: 'src/index.ts', line: 99 } },
  ] }];
  const decision = { effective_findings: [
    { finding_id: 'in', effective_score: 1 }, { finding_id: 'out', effective_score: 1 }, { finding_id: 'low', effective_score: 0.25 },
  ] };
  const fail = groundTruth.assess(entry, 'FAIL', results, decision, 0.4);
  assert.equal(fail.agrees, true);
  assert.deepEqual(fail.fix_overlap.findings.map(f => f.finding_id), ['in']);
  assert.equal(fail.fix_overlap.threat_matched, true);
  assert.equal(groundTruth.assess(entry, 'PASS', results, decision, 0.4).agrees, false);
  assert.equal(groundTruth.assess({ ...entry, expected: 'PASS', fix_changed_lines: null }, 'PASS', [], { effective_findings: [] }, 0.4).agrees, true);
});
