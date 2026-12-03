const test = require('node:test');
const assert = require('node:assert/strict');
const { decide } = require('../src/mcpsecure/policy/engine');
const ruleset = require('../src/mcpsecure/ruleset.json');

const bundle = (over = {}) => ({ files: [{ path: 's.py' }], coverage: { tool_discovery: 'full', notes: [] }, ...over });
const fn = (start, end) => ({ name: 'f', start_line: start, end_line: end });
const finding = (id, threat, score, severity, file = 's.py', span = fn(1, 10)) => ({
  finding_id: id, threat, score, severity, location: { file, line: span.start_line, function: span, tool_id: null }, summary: id,
});
const slot = (id, kind, status, findings = [], required = true) => ({
  slot: id, kind, required, result: { status, findings, coverage: { units_total: 1, units_analyzed: status === 'ok' ? 1 : 0, notes: [] } },
});
const clean = () => [slot('ast_taint', 'code', 'ok'), slot('model_b', 'code', 'ok'), slot('model_a', 'text', 'ok')];

test('clean results PASS with no reasons', () => {
  const d = decide(clean(), bundle(), ruleset);
  assert.equal(d.verdict, 'PASS');
  assert.deepEqual(d.reasons, []);
});

test('a required analyzer that did not run blocks PASS (fail-closed)', () => {
  const s = clean();
  s[1] = slot('model_b', 'code', 'unavailable');
  const d = decide(s, bundle(), ruleset);
  assert.equal(d.verdict, 'REVIEW');
  assert.equal(d.reasons[0].rule, 'required_analyzer_unavailable');
});

test('no code coverage (e.g. a Go server) is REVIEW, never PASS', () => {
  const s = [slot('ast_taint', 'code', 'not_applicable'), slot('model_b', 'code', 'not_applicable'), slot('model_a', 'text', 'ok')];
  const d = decide(s, bundle({ files: [] }), ruleset);
  assert.equal(d.verdict, 'REVIEW');
  assert.ok(d.reasons.some(r => r.rule === 'insufficient_code_coverage'));
});

test('no MCP tools discovered is REVIEW', () => {
  const d = decide(clean(), bundle({ coverage: { tool_discovery: 'none', notes: [] } }), ruleset);
  assert.equal(d.verdict, 'REVIEW');
  assert.ok(d.reasons.some(r => r.rule === 'no_tools_discovered'));
});

test('an AST high finding hard-fails', () => {
  const s = clean();
  s[0] = slot('ast_taint', 'code', 'ok', [finding('a1', 'command_injection', 1.0, 'high')]);
  const d = decide(s, bundle(), ruleset);
  assert.equal(d.verdict, 'FAIL');
  assert.ok(d.reasons.some(r => r.rule === 'ast_high_hard_fail'));
});

test('an uncorroborated Model B fail-level finding is capped to REVIEW', () => {
  const s = clean();
  s[1] = slot('model_b', 'code', 'ok', [finding('b1', 'sql_injection', 0.9, 'high')]);
  const d = decide(s, bundle(), ruleset);
  assert.equal(d.verdict, 'REVIEW');
  assert.equal(d.effective_findings[0].effective_score, 0.55);
});

test('an uncorroborated Model B review-level finding becomes evidence only', () => {
  const s = clean();
  s[1] = slot('model_b', 'code', 'ok', [finding('b1', 'path_traversal', 0.6, 'medium')]);
  assert.equal(decide(s, bundle(), ruleset).verdict, 'PASS');
});

test('Model B keeps its score when AST corroborates in an overlapping function of the same file', () => {
  const s = clean();
  s[0] = slot('ast_taint', 'code', 'ok', [finding('a1', 'path_traversal', 0.55, 'medium', 's.py', fn(3, 8))]);
  s[1] = slot('model_b', 'code', 'ok', [finding('b1', 'path_traversal', 0.9, 'high', 's.py', fn(1, 10))]);
  const d = decide(s, bundle(), ruleset);
  assert.equal(d.verdict, 'FAIL');
  assert.equal(d.effective_findings.find(e => e.finding_id === 'b1').corroborated_by, 'a1');
});

test('corroboration needs the same file and the same threat', () => {
  const s = clean();
  s[0] = slot('ast_taint', 'code', 'ok', [finding('a1', 'path_traversal', 0.55, 'medium', 'other.py', fn(1, 10))]);
  s[1] = slot('model_b', 'code', 'ok', [finding('b1', 'path_traversal', 0.9, 'high', 's.py', fn(1, 10)), finding('b2', 'ssrf', 0.9, 'high', 'other.py', fn(1, 10))]);
  const d = decide(s, bundle(), ruleset);
  assert.equal(d.verdict, 'REVIEW');
  assert.ok(d.effective_findings.every(e => e.slot !== 'model_b' || e.effective_score === 0.55));
});

test('the policy is deterministic', () => {
  const s = clean();
  s[1] = slot('model_b', 'code', 'ok', [finding('b1', 'sql_injection', 0.9, 'high'), finding('b0', 'ssrf', 0.5, 'medium')]);
  assert.equal(JSON.stringify(decide(s, bundle(), ruleset)), JSON.stringify(decide(s, bundle(), ruleset)));
});

test('a Model B whose artifact hash is not pinned by the ruleset cannot PASS', () => {
  const s = clean();
  s[1].result.analyzer = { id: 'model_b', artifact_hash: 'sha256:' + '0'.repeat(64) };
  const d = decide(s, bundle(), ruleset);
  assert.equal(d.verdict, 'REVIEW');
  assert.ok(d.reasons.some(r => r.rule === 'unpinned_analyzer_version'));
  s[1].result.analyzer.artifact_hash = ruleset.analyzerPins.model_b;
  assert.equal(decide(s, bundle(), ruleset).verdict, 'PASS');
});

test('skipped code files and runtime-built descriptions block PASS (policy-v5)', () => {
  const d1 = decide(clean(), bundle({ coverage: { tool_discovery: 'full', notes: [], skipped_code: [{ path: 'big.py', reason: 'over 400000 bytes' }] } }), ruleset);
  assert.equal(d1.verdict, 'REVIEW');
  assert.ok(d1.reasons.some(r => r.rule === 'source_not_fully_analysed'));
  const d2 = decide(clean(), bundle({ coverage: { tool_discovery: 'partial', notes: [], unresolved_descriptions: ['s.py#t'] } }), ruleset);
  assert.equal(d2.verdict, 'REVIEW');
  assert.ok(d2.reasons.some(r => r.rule === 'runtime_descriptions'));
});

test('a code analyzer that ran counts as coverage even with nothing to score', () => {
  const s = clean();
  s[0] = slot('ast_taint', 'code', 'not_applicable');
  s[1] = { ...slot('model_b', 'code', 'ok'), result: { status: 'ok', findings: [], coverage: { units_total: 0, units_analyzed: 0, notes: [] } } };
  assert.equal(decide(s, bundle(), ruleset).verdict, 'PASS');
});

// ── policy-v6: tool-handler trust and unreachable code ──────────────────────

const inTool = (f, toolId = 's.py#run') => ({ ...f, location: { ...f.location, tool_id: toolId } });
// cap_outside_reachable is implemented but off in ruleset.json until its anchoring is fixed (spec Appendix D).
const withReachCap = (() => {
  const r = JSON.parse(JSON.stringify(ruleset));
  const at = r.rules.findIndex(x => x.id === 'model_b_requires_corroboration');
  r.rules.splice(at, 0, { id: 'unreachable_code_is_evidence', type: 'cap_outside_reachable', slots: ['model_b'], cap: 0.25 });
  return r;
})();

test('v6: a strong Model B finding inside a tool handler FAILs without AST corroboration', () => {
  const s = clean();
  s[1] = slot('model_b', 'code', 'ok', [inTool(finding('b1', 'ssrf', 0.9, 'high'))]);
  const d = decide(s, bundle(), ruleset);
  assert.equal(d.verdict, 'FAIL');
  assert.equal(d.effective_findings[0].effective_score, 0.9);
  assert.equal(d.effective_findings[0].corroborated_by, 'tool_handler');
});

test('v6: a tool-handler finding below trusted_min_score is still capped to REVIEW', () => {
  const s = clean();
  const min = ruleset.rules.find(r => r.id === 'model_b_requires_corroboration').trusted_min_score;
  s[1] = slot('model_b', 'code', 'ok', [inTool(finding('b1', 'ssrf', min - 0.05, 'high'))]);
  const d = decide(s, bundle(), ruleset);
  assert.equal(d.verdict, 'REVIEW');
  assert.equal(d.effective_findings[0].effective_score, 0.55);
});

test('v6: a Model B finding in code no tool reaches is evidence only', () => {
  const s = clean();
  s[1] = slot('model_b', 'code', 'ok', [finding('b1', 'command_injection', 1.0, 'high', 'scripts/build.js')]);
  const files = [{ path: 's.py', tool_reachable: true }, { path: 'scripts/build.js', tool_reachable: false }];
  const d = decide(s, bundle({ files }), withReachCap);
  assert.equal(d.verdict, 'PASS');
  assert.equal(d.effective_findings[0].effective_score, 0.25);
  assert.equal(d.effective_findings[0].rule, 'unreachable_code_is_evidence');
});

test('v6: unknown reachability (no tools discovered) never lowers a finding', () => {
  const s = clean();
  s[1] = slot('model_b', 'code', 'ok', [finding('b1', 'command_injection', 1.0, 'high', 'scripts/build.js')]);
  const files = [{ path: 'scripts/build.js', tool_reachable: null }];
  const d = decide(s, bundle({ files, coverage: { tool_discovery: 'none', notes: [] } }), withReachCap);
  assert.equal(d.verdict, 'REVIEW');
  assert.equal(d.effective_findings[0].effective_score, 0.55);
});

test('v6: SQL injection in a tool handler still needs AST corroboration (database servers query by design)', () => {
  const s = clean();
  s[1] = slot('model_b', 'code', 'ok', [inTool(finding('b1', 'sql_injection', 0.97, 'high'))]);
  const d = decide(s, bundle(), ruleset);
  assert.equal(d.verdict, 'REVIEW');
  assert.equal(d.effective_findings[0].effective_score, 0.55);
});

// ── policy-v8: text-threat rules (FINAL1_TEAM_PLAN §3.2 step 5) ─────────────
// A tool-description finding: no file or line, tied to a tool.
const textFinding = (id, threat, score, severity, source) => ({
  finding_id: id, threat, score, severity, summary: id,
  location: { file: null, line: null, function: null, tool_id: 'tool:t' },
  ...(source ? { details: { source } } : {}),
});
const withText = (findings, extra = {}) => {
  const s = clean();
  s[2] = { ...slot('model_a', 'text', 'ok', findings), ...extra };
  return s;
};
const reason = (d, id) => d.reasons.find(r => r.rule === id);

test('v8: the policy version is policy-v8', () => {
  assert.equal(ruleset.policyVersion, 'policy-v8');
});

test('v8: a Model A tool-poisoning score at or above the fail threshold FAILs', () => {
  const d = decide(withText([textFinding('p1', 'tool_poisoning', 0.9, 'high')]), bundle(), ruleset);
  assert.equal(d.verdict, 'FAIL');
  assert.deepEqual(reason(d, 'model_a_poison_fail').finding_ids, ['p1']);
});

test('v8: Model A tool poisoning below the fail threshold is REVIEW, not FAIL', () => {
  const d = decide(withText([textFinding('p1', 'tool_poisoning', 0.6, 'medium')]), bundle(), ruleset);
  assert.equal(d.verdict, 'REVIEW');
  assert.equal(reason(d, 'model_a_poison_fail'), undefined);
});

test('v8: the poison FAIL rule is for the trained model, not the regex stand-in in its slot', () => {
  const d = decide(withText([textFinding('p1', 'tool_poisoning', 0.8, 'high')], { fallbackUsed: true }), bundle(), ruleset);
  assert.equal(reason(d, 'model_a_poison_fail'), undefined);
});

test('v8: preference manipulation alone is at most REVIEW, even at a fail-level score', () => {
  const d = decide(withText([textFinding('m1', 'preference_manipulation', 0.95, 'high')]), bundle(), ruleset);
  assert.equal(d.verdict, 'REVIEW');
  assert.equal(d.effective_findings[0].effective_score, 0.74);
  assert.deepEqual(reason(d, 'pma_at_most_review').finding_ids, ['m1']);
});

test('v8: preference manipulation below the review threshold stays evidence (PASS)', () => {
  const d = decide(withText([textFinding('m1', 'preference_manipulation', 0.3, 'low')]), bundle(), ruleset);
  assert.equal(d.verdict, 'PASS');
});

test('v8: preference manipulation next to a fail-level poison finding still FAILs (the poison decides)', () => {
  const d = decide(withText([
    textFinding('m1', 'preference_manipulation', 0.74, 'medium'),
    textFinding('p1', 'tool_poisoning', 0.97, 'high'),
  ]), bundle(), ruleset);
  assert.equal(d.verdict, 'FAIL');
});

test('v8: an indicator_rule finding alone is exactly REVIEW, whatever score it carries', () => {
  for (const [score, severity] of [[0.4, 'medium'], [0.95, 'high'], [0.1, 'low']]) {
    const d = decide(withText([textFinding('i1', 'tool_poisoning', score, severity, 'indicator_rule')]), bundle(), ruleset);
    assert.equal(d.verdict, 'REVIEW', `score ${score}`);
    assert.equal(reason(d, 'model_a_poison_fail'), undefined, `score ${score}: the safety net must never FAIL`);
  }
});

test('v8: a metadata_mismatch finding alone is exactly REVIEW', () => {
  for (const score of [0.55, 0.9, 0.1]) {
    const s = clean();
    s.push(slot('desc_capability', 'metadata', 'ok', [textFinding('d1', 'metadata_mismatch', score, 'medium')], false));
    const d = decide(s, bundle(), ruleset);
    assert.equal(d.verdict, 'REVIEW', `score ${score}`);
  }
});

test('v8: an indicator_rule finding next to a fail-level poison finding FAILs (it is not alone)', () => {
  const d = decide(withText([
    textFinding('i1', 'tool_poisoning', 0.4, 'medium', 'indicator_rule'),
    textFinding('p1', 'tool_poisoning', 0.99, 'high'),
  ]), bundle(), ruleset);
  assert.equal(d.verdict, 'FAIL');
  assert.deepEqual(reason(d, 'model_a_poison_fail').finding_ids, ['p1']);
});

test('a capped finding names the analyzers that could have corroborated it (no "undefined")', () => {
  const s = clean();
  s[1] = slot('model_b', 'code', 'ok', [finding('b1', 'sql_injection', 0.9, 'high')]);
  const r = decide(s, bundle(), ruleset).reasons.find(x => x.rule === 'model_b_requires_corroboration');
  assert.match(r.message, /no corroborating ast_taint or ts_taint finding/);
  assert.doesNotMatch(r.message, /undefined/);
});
