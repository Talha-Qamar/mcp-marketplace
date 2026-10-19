/**
 * MCP Secure — ground truth for the real demo servers
 * ===================================================
 * When a scan's source is one of the real servers in real_demo.json (same
 * repository, subdirectory and commit), the scan record carries that server's
 * external label (GitHub Advisory Database) and whether the verdict agrees:
 *
 *   vulnerable release        → agrees when the verdict is not PASS
 *   patched / no advisory     → agrees when the verdict is PASS
 *
 * For a vulnerable release it also reports which counted findings lie in the
 * code the official fix changed (same file; the finding's line or function
 * overlaps a changed line), i.e. whether the scanner pointed at the real bug.
 * The label never influences the verdict: it is attached after the policy ran.
 */

const DATA = require('./real_demo.json');

function sameRepo(a, b) {
  return String(a || '').toLowerCase().replace(/\.git$/, '') === String(b || '').toLowerCase().replace(/\.git$/, '');
}

function find(source) {
  if (!source || !source.commit_sha) return null;
  return DATA.servers.find(s => s.commit === source.commit_sha
    && (s.subdir || null) === (source.subdir || null)
    && sameRepo(s.repo, source.repo_url)) || null;
}

function assess(entry, verdict, results, decision, reviewMin) {
  const agrees = entry.expected === 'PASS' ? verdict === 'PASS' : verdict !== 'PASS';
  const out = {
    key: entry.key,
    name: entry.name,
    url: entry.url,
    label: entry.label,
    expected: entry.expected,
    verdict,
    agrees,
    fix_overlap: null,
  };
  const fix = entry.fix_changed_lines;
  if (!fix || !Object.keys(fix).length) return out;

  const counted = new Map((decision.effective_findings || [])
    .filter(e => e.effective_score >= reviewMin).map(e => [e.finding_id, e]));
  const hits = [];
  for (const s of results) {
    for (const f of s.findings) {
      const e = counted.get(f.finding_id);
      const loc = f.location || {};
      const changed = loc.file && fix[loc.file];
      if (!e || !changed) continue;
      const fn = loc.function || {};
      const lo = fn.start_line || loc.line;
      const hi = fn.end_line || loc.line;
      const evLines = ((f.details && f.details.evidence_lines) || []).map(l => l.line);
      const inFix = changed.some(n => (lo && hi && n >= lo && n <= hi) || n === loc.line || evLines.includes(n));
      if (!inFix) continue;
      hits.push({
        finding_id: f.finding_id, slot: s.slot, threat: f.threat, file: loc.file, line: loc.line,
        function: fn.name || null, threat_matches: (entry.label.threats || []).includes(f.threat),
      });
    }
  }
  out.fix_overlap = {
    files: Object.keys(fix),
    findings: hits,
    threat_matched: hits.some(h => h.threat_matches),
  };
  return out;
}

module.exports = { find, assess, servers: () => DATA.servers };
