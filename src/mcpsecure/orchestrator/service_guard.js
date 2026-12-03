#!/usr/bin/env node
/**
 * MCP Secure — guard for one local analyzer service (fix for bug B-P6)
 * ===================================================================
 * usage: node service_guard.js <cmd> [args...]     (cwd and env are inherited)
 *
 * local_services.js starts every analyzer through this guard instead of
 * directly. Before, a service started by `npm start` kept running after the
 * marketplace died (for example SIGKILL in the crash test). Its stderr was then
 * a closed pipe, so the next log line failed: /v1/health still said OK, but
 * every /v1/analyze call broke and each scan fell back to REVIEW.
 *
 * The guard fixes both halves:
 *  - Its stdin is a pipe from the marketplace. A pipe closes when the process
 *    holding the other end exits for any reason, SIGKILL included, so stdin
 *    ending means "the marketplace is gone": stop the service and exit.
 *  - The service's stderr goes to the guard, which forwards it on a best-effort
 *    basis. The guard outlives the service, so the service never writes into a
 *    closed pipe; if the guard's own stderr is closed, output is dropped.
 * SIGTERM / SIGINT / SIGHUP sent to the guard are passed on to the service.
 */
const { spawn } = require('child_process');

const [cmd, ...args] = process.argv.slice(2);
if (!cmd) {
  process.stderr.write('usage: node service_guard.js <cmd> [args...]\n');
  process.exit(2);
}

let stderrOpen = true;
process.stderr.on('error', () => { stderrOpen = false; });
function forward(chunk) {
  if (!stderrOpen) return;
  try { process.stderr.write(chunk); } catch (_) { stderrOpen = false; }
}

const child = spawn(cmd, args, { stdio: ['ignore', 'ignore', 'pipe'] });
child.stderr.on('data', forward);

let stopping = false;
function stop() {
  if (stopping) return;
  stopping = true;
  try { child.kill('SIGTERM'); } catch (_) { /* already gone */ }
  // a service that ignores SIGTERM is killed; the guard never lingers
  setTimeout(() => { try { child.kill('SIGKILL'); } catch (_) { /* gone */ } process.exit(0); }, 3000).unref();
}

child.on('error', e => { forward(`service_guard: could not start ${cmd}: ${e.message}\n`); process.exit(1); });
child.on('exit', (code, signal) => process.exit(stopping ? 0 : (code ?? (signal ? 1 : 0))));

process.stdin.on('end', stop);
process.stdin.on('close', stop);
process.stdin.on('error', stop);
process.stdin.resume();
for (const sig of ['SIGTERM', 'SIGINT', 'SIGHUP']) process.on(sig, stop);
