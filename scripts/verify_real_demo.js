#!/usr/bin/env node
/**
 * Scan every server in src/mcpsecure/real_demo.json with the current pipeline
 * and record the measured verdict next to its external label:
 *
 *   node scripts/verify_real_demo.js            scan all, print a table, save `measured`
 *   node scripts/verify_real_demo.js --check    exit 1 if any verdict disagrees with its label
 *
 * Needs network (git) and the analyzer services (started if not running).
 */
const fs = require('fs');
const path = require('path');
const { runScan } = require('../src/mcpsecure/engine');
const { ensureLocalAnalyzers, stopLocalAnalyzers } = require('../src/mcpsecure/orchestrator/local_services');

const FILE = path.join(__dirname, '..', 'src', 'mcpsecure', 'real_demo.json');

(async () => {
  const data = JSON.parse(fs.readFileSync(FILE, 'utf8'));
  await ensureLocalAnalyzers({ log: () => {} });
  let disagree = 0;
  try {
    for (const s of data.servers) {
      const t0 = Date.now();
      const rec = await runScan({
        serverId: `verify:${s.key}`,
        source: { kind: 'git', repo_url: s.url, ref: s.ref },
        listing: { name: s.name },
      });
      const gt = rec.ground_truth;
      if (!gt) throw new Error(`${s.key}: scan did not match its real_demo entry (commit ${rec.subject.commit_sha})`);
      const fix = gt.fix_overlap;
      s.measured = {
        verdict: rec.verdict,
        agrees: gt.agrees,
        flagged_in_fix: fix ? fix.findings.length > 0 : null,
        threat_matched_in_fix: fix ? fix.threat_matched : null,
        rules: rec.policy.reasons.filter(r => r.verdict).map(r => r.rule),
        policy_version: rec.policyVersion,
        seconds: Math.round((Date.now() - t0) / 100) / 10,
        at: new Date().toISOString(),
      };
      if (!gt.agrees) disagree++;
      const m = s.measured;
      console.log(`${gt.agrees ? '✓' : '✗'} ${s.name.padEnd(48)} label=${s.label.kind.padEnd(11)} verdict=${m.verdict.padEnd(6)} `
        + `${m.flagged_in_fix === null ? '' : `in-fix=${m.threat_matched_in_fix ? 'threat' : m.flagged_in_fix ? 'other' : 'no'}`} ${m.seconds}s`);
    }
  } finally {
    stopLocalAnalyzers();
  }
  if (!process.argv.includes('--check')) fs.writeFileSync(FILE, JSON.stringify(data, null, 1) + '\n');
  console.log(`\n${data.servers.length - disagree}/${data.servers.length} verdicts agree with their external label`);
  process.exit(process.argv.includes('--check') && disagree ? 1 : 0);
})().catch(e => { console.error(e); stopLocalAnalyzers(); process.exit(2); });
