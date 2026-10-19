#!/usr/bin/env node
/**
 * Live rug-pull demo with real code (needs push access to the testbed repo).
 *
 *   node scripts/testbed.js reset     put mcp-maigret v1.0.13 (patched) on `watcher-real`
 *   node scripts/testbed.js rugpull   commit mcp-maigret v1.0.12 (CVE-2026-2130) on top
 *   node scripts/testbed.js status    show which release `watcher-real` holds
 *
 * Both versions are the unmodified upstream trees of BurtTheCoder/mcp-maigret
 * (MIT, LICENSE included), so the code is real; only the order is staged: an
 * approved release followed by a commit that brings the vulnerable code back,
 * which is what a publisher turning malicious does. Each action is a normal new
 * commit (never a force push). Then press "Poll Now" on /watcher.
 */

const { execFileSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const REPO = process.env.MCS_TESTBED_REPO || 'https://github.com/Talha-Qamar/mcp-secure-testbed';
const BRANCH = 'watcher-real';
const UPSTREAM = 'https://github.com/BurtTheCoder/mcp-maigret';
const SOURCE = { rugpull: 'v1.0.12', reset: 'v1.0.13' };
const DESCRIBE = { 'v1.0.12': 'v1.0.12 (vulnerable, CVE-2026-2130)', 'v1.0.13': 'v1.0.13 (patched)' };
const action = process.argv[2];

if (!['rugpull', 'reset', 'status'].includes(action)) {
  console.error('usage: node scripts/testbed.js rugpull|reset|status');
  process.exit(2);
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'mcs-testbed-'));
const git = (...args) => execFileSync('git', args, { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'inherit'] }).trim();
try {
  git('init', '-q');
  git('remote', 'add', 'origin', `${REPO}.git`);
  git('remote', 'add', 'upstream', `${UPSTREAM}.git`);
  for (const tag of Object.values(SOURCE)) git('fetch', '-q', '--depth', '1', 'upstream', `refs/tags/${tag}:refs/upstream/${tag}`);
  const tree = ref => git('rev-parse', `${ref}^{tree}`);
  const exists = git('ls-remote', 'origin', `refs/heads/${BRANCH}`) !== '';
  if (exists) git('fetch', '-q', '--depth', '1', 'origin', BRANCH);
  const current = exists ? tree(`origin/${BRANCH}`) : null;
  const holds = Object.values(SOURCE).find(t => current === tree(`refs/upstream/${t}`));
  if (action === 'status') {
    console.log(exists ? `${BRANCH} @ ${git('rev-parse', '--short', `origin/${BRANCH}`)}: ${holds ? DESCRIBE[holds] : 'other'}` : `${BRANCH} does not exist yet (run reset)`);
  } else {
    const tag = SOURCE[action];
    const target = tree(`refs/upstream/${tag}`);
    if (target === current) {
      console.log(`${BRANCH} already holds mcp-maigret ${DESCRIBE[tag]}; nothing to push`);
    } else {
      const msg = action === 'rugpull' ? 'Update server code' : 'mcp-maigret v1.0.13 (upstream, unmodified)';
      const commit = execFileSync('git', ['commit-tree', target, ...(exists ? ['-p', `origin/${BRANCH}`] : []), '-m', msg], {
        cwd: dir, encoding: 'utf8',
        env: { ...process.env, GIT_AUTHOR_NAME: 'testbed', GIT_AUTHOR_EMAIL: 'testbed@users.noreply.github.com', GIT_COMMITTER_NAME: 'testbed', GIT_COMMITTER_EMAIL: 'testbed@users.noreply.github.com' },
      }).trim();
      git('push', '-q', 'origin', `${commit}:refs/heads/${BRANCH}`);
      console.log(`pushed ${commit.slice(0, 12)} to ${BRANCH}: mcp-maigret ${DESCRIBE[tag]}. ${action === 'rugpull' ? 'Now press "Poll Now" on /watcher.' : ''}`);
    }
  }
} finally {
  fs.rmSync(dir, { recursive: true, force: true });
}
