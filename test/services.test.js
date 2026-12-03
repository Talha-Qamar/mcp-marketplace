/**
 * Analyzer services and a crashed parent (the resilience test SIGKILLs it).
 * Before the B-P6 fix they outlived it with a closed stderr pipe: a log write
 * then broke the HTTP response, every request got "socket hang up" and every
 * later scan fell back to REVIEW. The launcher now runs each service under
 * service_guard.js, which stops it with its parent; services also guard their
 * own log writes (first test).
 */
const test = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('child_process');
const path = require('path');

const ROOT = path.join(__dirname, '..');

async function health(url) {
  try {
    const r = await fetch(`${url}/v1/health`, { signal: AbortSignal.timeout(2000) });
    return r.status;
  } catch (e) {
    return e.cause ? e.cause.code || e.cause.message : e.message;
  }
}

test('the AST service keeps answering after its stderr pipe is closed', async () => {
  const port = 8790 + Math.floor(Math.random() * 100);
  const url = `http://127.0.0.1:${port}`;
  const child = spawn(process.env.MCS_PYTHON || 'python3', [path.join(ROOT, 'ast_taint_analyzer', 'service.py'), '--port', String(port)],
    { cwd: ROOT, stdio: ['ignore', 'ignore', 'pipe'] });
  try {
    let up = false;
    for (let i = 0; i < 60 && !up; i++) { up = (await health(url)) === 200; if (!up) await new Promise(r => setTimeout(r, 250)); }
    assert.ok(up, 'service did not start');
    child.stderr.destroy(); // what the service sees when its parent dies
    await new Promise(r => setTimeout(r, 200));
    for (let i = 0; i < 3; i++) assert.equal(await health(url), 200);
  } finally {
    child.kill('SIGKILL');
  }
});

/*
 * B-P6 (eval/TEST_CASES.md): analyzers started by local_services.js must stop
 * when the marketplace exits for any reason, and a closed stderr upstream must
 * not break them. The stand-in service writes to stderr on every analyze call,
 * unguarded, as model_a_service/serve.py does.
 */
const FIXTURE = path.join(ROOT, 'test', 'fixtures', 'stderr_service.py');
const PY = process.env.MCS_PYTHON || 'python3';

async function analyze(url) {
  try {
    const r = await fetch(`${url}/v1/analyze`, { method: 'POST', body: '{}', signal: AbortSignal.timeout(2000) });
    return r.status;
  } catch (e) {
    return e.cause ? e.cause.code || e.cause.message : e.message;
  }
}

async function until(fn, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return true; await new Promise(r => setTimeout(r, 200)); }
  return false;
}

const freePort = () => 8900 + Math.floor(Math.random() * 90);

test('B-P6: an analyzer started by the launcher stops when the marketplace is SIGKILLed', async () => {
  const port = freePort();
  const url = `http://127.0.0.1:${port}`;
  const script = `
    const { startService } = require(${JSON.stringify(path.join(ROOT, 'src/mcpsecure/orchestrator/local_services'))});
    startService({ cmd: ${JSON.stringify(PY)}, args: [${JSON.stringify(FIXTURE)}, '--port', '${port}'], cwd: ${JSON.stringify(ROOT)} }, { log: () => {} });
    setInterval(() => {}, 1000);`;
  const parent = spawn(process.execPath, ['-e', script], { cwd: ROOT, stdio: 'ignore' });
  try {
    assert.ok(await until(async () => (await health(url)) === 200, 15000), 'service did not start');
    assert.equal(await analyze(url), 200);
    await new Promise(r => { parent.on('exit', r); parent.kill('SIGKILL'); }); // no exit handlers run
    const gone = await until(async () => (await health(url)) !== 200, 10000);
    assert.ok(gone, 'service still running after its parent was SIGKILLed');
  } finally {
    try { parent.kill('SIGKILL'); } catch (_) { /* already gone */ }
  }
});

test('B-P6: stopLocalAnalyzers stops a launched service', async () => {
  const { startService, stopLocalAnalyzers } = require('../src/mcpsecure/orchestrator/local_services');
  const port = freePort();
  const url = `http://127.0.0.1:${port}`;
  startService({ cmd: PY, args: [FIXTURE, '--port', String(port)], cwd: ROOT }, { log: () => {} });
  try {
    assert.ok(await until(async () => (await health(url)) === 200, 15000), 'service did not start');
  } finally {
    stopLocalAnalyzers();
  }
  assert.ok(await until(async () => (await health(url)) !== 200, 10000), 'service still running after stopLocalAnalyzers()');
});

test('B-P6: a launched service keeps analyzing after the launcher stops reading its stderr', async () => {
  const { startService, stopLocalAnalyzers } = require('../src/mcpsecure/orchestrator/local_services');
  const port = freePort();
  const url = `http://127.0.0.1:${port}`;
  const guard = startService({ cmd: PY, args: [FIXTURE, '--port', String(port)], cwd: ROOT }, { log: () => {} });
  try {
    assert.ok(await until(async () => (await health(url)) === 200, 15000), 'service did not start');
    guard.stderr.destroy(); // the same closed pipe a dead parent leaves behind
    await new Promise(r => setTimeout(r, 200));
    for (let i = 0; i < 3; i++) assert.equal(await analyze(url), 200);
  } finally {
    stopLocalAnalyzers();
  }
});
