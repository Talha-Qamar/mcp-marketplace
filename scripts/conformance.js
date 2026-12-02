#!/usr/bin/env node
/**
 * Analyzer contract conformance suite (spec §6.5).
 *
 *   node scripts/conformance.js --url http://127.0.0.1:8703
 *
 * An analyzer must pass this before it is added to config/analyzers.json.
 * Golden bundles are produced by ingesting the bundled demo servers, so they
 * are always current with the bundle format. Checks:
 *   1. /v1/health and /v1/analyze responses validate against contracts/*.schema.json
 *   2. analysing the same bundle twice gives byte-identical results
 *   3. findings are sorted as the contract requires and use known threat ids
 *   4. empty and unsupported-language bundles return a contract status, not an HTTP error
 *   5. triage analyzers (consumes: findings) honour the recommendation contract: they cite only
 *      findings they were given, emit no findings of their own, and stay deterministic
 */

const Ajv = require('ajv/dist/2020');
const { ingest } = require('../src/mcpsecure/ingest');
const threats = require('../contracts/threats.json').threats;

const args = process.argv.slice(2);
const url = (args[args.indexOf('--url') + 1] || '').replace(/\/$/, '');
if (!url || args.indexOf('--url') < 0) {
  console.error('usage: node scripts/conformance.js --url <analyzer base url>');
  process.exit(2);
}

const ajv = new Ajv({ allErrors: true, strict: false });
const validHealth = ajv.compile(require('../contracts/analyzer-health.schema.json'));
const validResult = ajv.compile(require('../contracts/analyzer-result.schema.json'));

let failures = 0;
const check = (ok, label, detail = '') => {
  console.log(`${ok ? '  ✓' : '  ✗'} ${label}${!ok && detail ? `\n      ${detail}` : ''}`);
  if (!ok) failures++;
};

async function analyze(bundle, context = {}) {
  const res = await fetch(`${url}/v1/analyze`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ bundle, context }),
    signal: AbortSignal.timeout(600000),
  });
  return { status: res.status, body: await res.text() };
}

/** A REVIEW triage context over a real bundle: two findings that drove the REVIEW, and one
 *  REVIEW reason with no finding ids (coverage) - which the contract says forces `uncertain`. */
function triageContext(bundle, mode = 'mixed') {
  const tool = (bundle.tools || [])[0] || null;
  const id = n => `sha256:${String(n).repeat(64).slice(0, 64)}`;
  const findings = [
    { slot: 'model_b', finding_id: id(1), threat: 'command_injection', cwe: 'CWE-78', score: 0.62,
      severity: 'medium', summary: 'possible command injection',
      location: { file: tool ? tool.file : null, line: tool ? tool.handler.start_line : null,
                  function: tool ? { ...tool.handler } : null, tool_id: tool ? tool.tool_id : null } },
    { slot: 'model_a', finding_id: id(2), threat: 'tool_poisoning', cwe: null, score: 0.55,
      severity: 'medium', summary: 'possible tool poisoning',
      location: { file: tool ? tool.file : null, line: null, function: null,
                  tool_id: tool ? tool.tool_id : null } },
  ];
  const scored = { rule: 'score_threshold', verdict: 'REVIEW', message: 'over review threshold',
                   finding_ids: [id(1), id(2)] };
  const coverage = { rule: 'insufficient_coverage', verdict: 'REVIEW',
                     message: 'insufficient code coverage', finding_ids: [] };
  const reasons = { findings: [scored], idless: [coverage], mixed: [scored, coverage] }[mode];
  return { verdict: 'REVIEW', reasons, findings: mode === 'idless' ? [] : findings };
}

function sortedLikeContract(findings) {
  const key = f => [(f.location && f.location.file) || '', (f.location && f.location.line) || 0, f.threat, f.finding_id];
  for (let i = 1; i < findings.length; i++) {
    const a = key(findings[i - 1]);
    const b = key(findings[i]);
    for (let j = 0; j < a.length; j++) {
      if (a[j] < b[j]) break;
      if (a[j] > b[j]) return false;
    }
  }
  return true;
}

(async () => {
  console.log(`Conformance: ${url}\n`);
  const health = await fetch(`${url}/v1/health`).then(r => r.json());
  check(validHealth(health), `health: valid (${health.id} ${health.version}, engine ${health.engine})`, ajv.errorsText(validHealth.errors));

  const golden = [];
  for (const name of ['weather-tools', 'db-helper', 'shell-runner']) {
    golden.push([name, await ingest({ source: { kind: 'local', path: `demo_servers/${name}` }, listing: { name } })]);
    golden.push([`${name} (bait)`, await ingest({ source: { kind: 'local', path: `demo_servers/${name}`, overlay: `demo_servers/_bait/${name}` }, listing: { name } })]);
  }
  const empty = { ...golden[0][1], files: [], tools: [], metadata_files: [], coverage: { tool_discovery: 'none', notes: [] } };
  const goOnly = { ...empty, files: [{ path: 'main.go', language: 'go', sha256: '0'.repeat(64), size: 12, content: 'package main' }] };

  for (const [label, bundle] of golden) {
    const a = await analyze(bundle);
    const b = await analyze(bundle);
    let parsed = null;
    try { parsed = JSON.parse(a.body); } catch (_) { /* reported below */ }
    check(a.status === 200 && parsed && validResult(parsed), `${label}: valid result (${parsed ? `${parsed.status}, ${parsed.findings.length} finding(s)` : `HTTP ${a.status}`})`,
      parsed ? ajv.errorsText(validResult.errors) : a.body.slice(0, 200));
    if (!parsed) continue;
    const strip = s => JSON.stringify({ ...JSON.parse(s), seconds: undefined });
    check(strip(a.body) === strip(b.body), `${label}: deterministic across two runs`);
    check(sortedLikeContract(parsed.findings), `${label}: findings in contract order`);
    const unknown = parsed.findings.filter(f => !threats[f.threat]).map(f => f.threat);
    check(unknown.length === 0, `${label}: threats are in contracts/threats.json`, `unknown: ${[...new Set(unknown)].join(', ')}`);
    check(parsed.analyzer.artifact_hash === health.artifact_hash, `${label}: result identity matches /v1/health`);
  }

  for (const [label, bundle] of [['empty bundle', empty], ['unsupported language only', goOnly]]) {
    const r = await analyze(bundle);
    let parsed = null;
    try { parsed = JSON.parse(r.body); } catch (_) { /* reported below */ }
    check(r.status === 200 && parsed && validResult(parsed) && ['not_applicable', 'ok', 'error'].includes(parsed.status),
      `${label}: contract status (${parsed ? parsed.status : `HTTP ${r.status}`})`);
  }

  // Triage analyzers (Model C): the recommendation contract (spec 6.2, FINAL1_PLAN 3).
  if ((health.consumes || []).includes('findings')) {
    // A bundle with a discovered tool, so the evidence a triage model extracts is real code;
    // fall back to the first golden bundle if tool discovery ever regresses to nothing.
    const bundle = (golden.find(([, b]) => (b.tools || []).length) || golden[0])[1];
    const ctx = triageContext(bundle);
    const r1 = await analyze(bundle, ctx);
    const r2 = await analyze(bundle, ctx);
    let t = null;
    try { t = JSON.parse(r1.body); } catch (_) { /* reported below */ }
    check(r1.status === 200 && t && validResult(t), 'triage: valid result with a REVIEW context',
      t ? ajv.errorsText(validResult.errors) : r1.body.slice(0, 200));
    if (t) {
      const rec = t.recommendation;
      check(!!rec, 'triage: result carries a recommendation');
      if (rec) {
        const sent = new Set(ctx.findings.map(f => f.finding_id));
        const per = rec.per_finding || [];
        check(per.every(x => sent.has(x.finding_id)),
          'triage: per_finding only cites findings it was given');
        check((rec.cited_finding_ids || []).every(x => sent.has(x)),
          'triage: cited_finding_ids only cites findings it was given');
        check(new Set(per.map(x => x.finding_id)).size === per.length,
          'triage: per_finding has no duplicate finding_id');
        check(typeof rec.rationale === 'string' && rec.rationale.length > 0,
          'triage: rationale is non-empty');
        // A REVIEW reason carrying no finding ids cannot be verified by a finding-level model,
        // so it can never be cleared: `approve` is ruled out whatever the per-finding scores say.
        // (It does not rule out `reject` -- a confirmed severe finding still stands on its own.)
        check(rec.decision !== 'approve',
          'triage: a REVIEW reason with no finding ids rules out approve', `got ${rec.decision}`);
        check(r1.body === r2.body, 'triage: deterministic across two runs with the same context');
      }
      // The advisory must never invent findings of its own: that is what would change a verdict.
      check(Array.isArray(t.findings) && t.findings.length === 0,
        'triage: emits no findings of its own (advisory only, FR-5.8)');
    }

    // Nothing to verify at all: the only REVIEW reason carries no finding ids.
    const idless = await analyze(bundle, triageContext(bundle, 'idless'));
    let ti = null;
    try { ti = JSON.parse(idless.body); } catch (_) { /* reported below */ }
    check(ti && validResult(ti) && (!ti.recommendation || ti.recommendation.decision === 'uncertain'),
      'triage: a REVIEW with no scorable finding is uncertain',
      ti && ti.recommendation ? `got ${ti.recommendation.decision}` : 'no result');

    const noCtx = await analyze(bundle, {});
    let t0 = null;
    try { t0 = JSON.parse(noCtx.body); } catch (_) { /* reported below */ }
    check(noCtx.status === 200 && t0 && validResult(t0) && ['ok', 'not_applicable'].includes(t0.status),
      `triage: empty context is a contract status, not an error (${t0 ? t0.status : `HTTP ${noCtx.status}`})`);
  }

  console.log(failures === 0 ? '\nPASS — conforms to analyzer contract v1' : `\nFAIL — ${failures} check(s) failed`);
  process.exit(failures === 0 ? 0 : 1);
})().catch(e => { console.error(e); process.exit(2); });
