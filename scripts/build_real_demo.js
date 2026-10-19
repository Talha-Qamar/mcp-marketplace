#!/usr/bin/env node
/**
 * Build src/mcpsecure/real_demo.json: the real MCP servers the demo uses, each
 * with a label that comes from outside this project.
 *
 *   vulnerable   a release inside an advisory's vulnerable range (GitHub
 *                Advisory Database, eval/corpus.json); expected: not approved
 *   patched      the advisory's first fixed release; expected: PASS
 *   no_advisory  an official/vendor server with no published advisory
 *                (eval/benign.json); expected: PASS. No advisory is not proof
 *                of safety, and the UI says so.
 *
 * For vulnerable releases the lines the official fix changed (eval/fix_lines.json,
 * old-side line numbers) are kept, so a scan can show whether the flagged code
 * is the code the maintainers patched.
 *
 * Nothing here is written by hand except the PICKS list below.
 * Usage: node scripts/build_real_demo.js   then   node scripts/verify_real_demo.js
 */
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const corpus = JSON.parse(fs.readFileSync(path.join(ROOT, 'eval/corpus.json'), 'utf8')).cases;
const benign = JSON.parse(fs.readFileSync(path.join(ROOT, 'eval/benign.json'), 'utf8')).cases;
const fixLines = JSON.parse(fs.readFileSync(path.join(ROOT, 'eval/fix_lines.json'), 'utf8'));

// [corpus or benign id, version]; `seed` puts the server in the catalog at startup.
const PICKS = [
  ['BurtTheCoder__mcp-maigret@v1.0.12', 'vulnerable', { seed: 'maigret-vulnerable' }],
  ['BurtTheCoder__mcp-maigret@v1.0.12', 'patched', { seed: 'maigret-patched' }],
  ['joshuayoes__ios-simulator-mcp@v1.3.2', 'vulnerable'],
  ['cyanheads__git-mcp-server@v2.1.4', 'vulnerable'],
  ['mobile-next__mobile-mcp@0.0.48', 'vulnerable'],
  ['Flux159__mcp-server-kubernetes@2.4.9', 'vulnerable'],
  ['haris-musa__excel-mcp-server@v0.1.7', 'vulnerable'],
  ['pipeboard-co__meta-ads-mcp@1.0.113', 'vulnerable'],
  ['apache__doris-mcp-server@0.6.0', 'vulnerable'],
  ['modelcontextprotocol__servers@2025.11.25', 'vulnerable', { seed: 'mcp-git-vulnerable' }],
  ['jamubc__gemini-mcp-tool@v1.1.5', 'vulnerable'],
  ['translated__lara-mcp@v0.0.11', 'vulnerable'],
  ['sooperset__mcp-atlassian@v0.16.1', 'vulnerable'],
  ['mcp-servers/time', 'no_advisory', { seed: 'mcp-time' }],
  ['mcp-servers/fetch', 'no_advisory'],
  ['exa-labs/exa-mcp-server', 'no_advisory'],
  ['tavily-ai/tavily-mcp', 'no_advisory'],
];

const CODE = /\.(py|ts|tsx|mts|cts|js|mjs|cjs|jsx)$/;
const repoName = repo => repo.replace(/^https:\/\/github\.com\//, '');
const treeUrl = (repo, ref, subdir) => `${repo}/tree/${ref}${subdir ? '/' + subdir : ''}`;
const advisoryUrl = ghsa => `https://github.com/advisories/${ghsa}`;

const entries = PICKS.map(([id, kind, opts = {}]) => {
  if (kind === 'no_advisory') {
    const b = benign.find(x => x.id === id);
    if (!b) throw new Error(`not in eval/benign.json: ${id}`);
    const name = b.subdir ? `${repoName(b.repo)}/${b.subdir.split('/').pop()}` : repoName(b.repo);
    return {
      key: id.replace(/[^\w.@-]+/g, '_'), name, repo: b.repo, subdir: b.subdir || null, ref: b.commit, commit: b.commit,
      url: treeUrl(b.repo, b.commit, b.subdir), expected: 'PASS', seed: opts.seed || null,
      label: { kind, source: 'No advisory in the GitHub Advisory Database for this package', advisories: [], threats: [] },
    };
  }
  const c = corpus.find(x => x.id === id);
  if (!c) throw new Error(`not in eval/corpus.json: ${id}`);
  const v = kind === 'patched' ? c.fixed : c.vulnerable;
  if (!v) throw new Error(`${id} has no ${kind} release`);
  const fix = kind === 'vulnerable' ? fixLines[id] || {} : {};
  const fixCode = Object.fromEntries(Object.entries(fix).filter(([f]) => CODE.test(f) && !f.startsWith('__')));
  const name = `${c.subdir ? `${repoName(c.repo)}/${c.subdir.split('/').pop()}` : repoName(c.repo)}@${v.tag}`;
  return {
    key: `${id}:${kind}`, name, repo: c.repo, subdir: c.subdir || null, ref: v.tag, commit: v.commit,
    url: treeUrl(c.repo, v.tag, c.subdir), expected: kind === 'patched' ? 'PASS' : 'NOT_PASS', seed: opts.seed || null,
    label: {
      kind,
      source: 'GitHub Advisory Database',
      threats: c.threats,
      cwes: c.cwes,
      vulnerable_tag: c.vulnerable.tag,
      fixed_tag: c.fixed ? c.fixed.tag : null,
      advisories: c.advisories.map(a => ({ ghsa: a.ghsa, cve: a.cve || null, severity: a.severity, summary: a.summary.trim(), url: advisoryUrl(a.ghsa) })),
    },
    fix_changed_lines: kind === 'vulnerable' ? fixCode : null,
  };
});

const out = {
  description: 'Real MCP servers for the demo, labelled by the GitHub Advisory Database (built by scripts/build_real_demo.js; verdicts measured by scripts/verify_real_demo.js).',
  servers: entries,
};
fs.writeFileSync(path.join(ROOT, 'src/mcpsecure/real_demo.json'), JSON.stringify(out, null, 1) + '\n');
console.log(`wrote ${entries.length} servers`);
