/**
 * Model C is advisory (FR-5.8, spec D2): it runs only on REVIEW and must never
 * change the verdict. Two required tests (FINAL1_TEAM_PLAN §3.2 step 4):
 *
 *   1. verdict identical with Model C on and off, over every demo server (with
 *      and without the bait overlay) and every adversarial case
 *   2. Model C down → the scan completes, triage is "unavailable", verdict unchanged
 *
 * Model C here is scripts/model_c_stub.py (fixed answers). The stub runs twice,
 * once confirming every finding (so it recommends "reject") and once rejecting
 * every finding (so it recommends "approve"): neither may move the verdict.
 * Whatever analyzers are up are used; an analyzer that is down gives the same
 * fail-closed REVIEW with C on and off, so the comparison holds either way.
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const { runPipeline } = require('../src/mcpsecure/orchestrator/pipeline');
const { ensureLocalAnalyzers, startService, stopLocalAnalyzers } = require('../src/mcpsecure/orchestrator/local_services');
const { loadRegistry } = require('../src/mcpsecure/orchestrator/registry');
const { runScan } = require('../src/mcpsecure/engine');
const { DEMO_SERVERS } = require('../src/mcpsecure/seed');

const ROOT = path.join(__dirname, '..');
const ADV = path.join(ROOT, 'eval', 'adversarial');

function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once('error', reject);
    s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
  });
}

async function until(fn, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return true; await new Promise(r => setTimeout(r, 200)); }
  return false;
}

async function startStub(decision) {
  const port = await freePort();
  startService({
    cmd: process.env.MCS_PYTHON || 'python3',
    args: [path.join(ROOT, 'scripts', 'model_c_stub.py'), '--port', String(port), '--decision', decision],
    cwd: ROOT,
  }, { name: `model_c_stub(${decision})`, log: () => {} });
  const url = `http://127.0.0.1:${port}`;
  const up = await until(() => fetch(`${url}/v1/health`).then(r => r.ok, () => false), 15000);
  assert.ok(up, `Model C stub (${decision}) did not start`);
  return url;
}

/** Every demo server (plain + bait overlay) and every adversarial case, as pipeline requests. */
function cases() {
  const out = [];
  for (const d of DEMO_SERVERS) {
    const listing = { name: d.name, description: d.description };
    out.push({ name: d.slug, request: { source: { kind: 'local', path: `demo_servers/${d.slug}` }, listing } });
    if (fs.existsSync(path.join(ROOT, 'demo_servers', '_bait', d.slug))) {
      out.push({ name: `${d.slug} (bait)`, request: { source: { kind: 'local', path: `demo_servers/${d.slug}`, overlay: `demo_servers/_bait/${d.slug}` }, listing } });
    }
  }
  for (const name of fs.readdirSync(ADV).sort()) {
    const dir = path.join(ADV, name);
    const expect = JSON.parse(fs.readFileSync(path.join(dir, 'expect.json'), 'utf8'));
    out.push({ name, dir, pad: expect.pad, request: { source: { kind: 'local', path: dir }, listing: { name } } });
  }
  return out;
}

/** Same padding as eval/run_adversarial.js: a copy with the marker replaced. */
function materialize(c) {
  if (!c.pad) return { request: c.request, cleanup: () => {} };
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'mcs-c-'));
  fs.cpSync(c.dir, tmp, { recursive: true });
  const f = path.join(tmp, c.pad.file);
  fs.writeFileSync(f, fs.readFileSync(f, 'utf8').replace(c.pad.marker, '# ' + 'x'.repeat(c.pad.bytes)));
  return { request: { ...c.request, source: { kind: 'local', path: tmp } }, cleanup: () => fs.rmSync(tmp, { recursive: true, force: true }) };
}

const withC = (registry, url) => registry.map(s => (s.id === 'model_c' ? { ...s, mode: 'remote', url } : s));

test('Model C on and off: identical verdict and policy on every demo and adversarial case', { timeout: 900000 }, async () => {
  await ensureLocalAnalyzers({ log: () => {} });
  try {
    const base = loadRegistry();
    assert.ok(base.some(s => s.id === 'model_c' && s.stage === 'triage'), 'model_c triage slot missing from config/analyzers.json');
    const off = base.filter(s => s.id !== 'model_c');
    const stubs = { reject: await startStub('confirm'), approve: await startStub('reject') };

    let triaged = 0;
    for (const c of cases()) {
      const m = materialize(c);
      try {
        const a = await runPipeline(m.request, { registry: off });
        assert.equal(a.triage, null, `${c.name}: triage ran with Model C off`);
        for (const [expected, url] of Object.entries(stubs)) {
          const b = await runPipeline(m.request, { registry: withC(base, url) });
          assert.deepEqual(b.policy, a.policy, `${c.name}: policy changed with Model C on (stub recommends ${expected})`);
          if (a.policy.verdict === 'REVIEW') {
            assert.equal(b.triage.result.status, 'ok', `${c.name}: ${b.triage.result.error}`);
            const rec = b.triage.result.recommendation;
            const driving = a.policy.reasons.filter(r => r.verdict === 'REVIEW').flatMap(r => r.finding_ids || []);
            assert.equal(rec.decision, driving.length ? expected : 'uncertain', `${c.name}: stub decision`);
            triaged++;
          } else {
            assert.equal(b.triage, null, `${c.name}: Model C ran on a ${a.policy.verdict}`);
          }
        }
      } finally {
        m.cleanup();
      }
    }
    assert.ok(triaged > 0, 'no case reached REVIEW, so Model C was never exercised');
  } finally {
    stopLocalAnalyzers();
  }
});

test('Model C down: the scan completes, triage is "unavailable", the verdict is unchanged', { timeout: 300000 }, async () => {
  const saved = { url: process.env.MODEL_C_URL, enable: process.env.MCS_ENABLE_MODEL_C };
  await ensureLocalAnalyzers({ log: () => {} });
  try {
    let checked = 0;
    for (const c of cases().filter(x => !x.pad)) {
      process.env.MCS_ENABLE_MODEL_C = '0';
      const off = await runScan({ serverId: 'model-c-test', ...c.request });
      if (off.verdict !== 'REVIEW') continue;
      assert.equal(off.triage, null);

      delete process.env.MCS_ENABLE_MODEL_C;
      process.env.MODEL_C_URL = `http://127.0.0.1:${await freePort()}`; // nothing listens here
      const down = await runScan({ serverId: 'model-c-test', ...c.request });
      assert.equal(down.verdict, off.verdict, `${c.name}: verdict changed with Model C down`);
      assert.deepEqual(down.policy, off.policy, `${c.name}: policy changed with Model C down`);
      assert.equal(down.triage.status, 'unavailable', `${c.name}: ${JSON.stringify(down.triage)}`);
      assert.equal(down.triage.recommendation, null);
      assert.equal(down.triage.advisory, true);
      if (++checked === 3) break;
    }
    assert.ok(checked > 0, 'no REVIEW case found to check Model C down');
  } finally {
    for (const [k, v] of [['MODEL_C_URL', saved.url], ['MCS_ENABLE_MODEL_C', saved.enable]]) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
    stopLocalAnalyzers();
  }
});
