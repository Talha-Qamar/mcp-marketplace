/**
 * MCP Secure — real-server demo picker (demo mode)
 * =================================================
 * Every entry is a real, published MCP server pinned to a release, labelled by
 * the GitHub Advisory Database (/api/mcs/real-demo, built by
 * scripts/build_real_demo.js and re-scanned by scripts/verify_real_demo.js):
 * known-vulnerable releases, the advisory's patched release, and official
 * servers with no published advisory. The last entry is the live rug-pull
 * branch for the watcher. Shown only when /api/mcs/config reports demoMode.
 */
const MCSTestbed = (() => {
  const THREAT = {
    command_injection: 'command injection', code_injection: 'code injection', path_traversal: 'path traversal',
    ssrf: 'SSRF', sql_injection: 'SQL injection', unsafe_deserialization: 'unsafe deserialization',
  };
  const GROUPS = {
    FAIL: 'Known-vulnerable releases (advisory): rejected',
    REVIEW: 'Known-vulnerable releases (advisory): held for review',
    PASS: 'Patched releases and servers with no advisory: approved',
  };
  const esc = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

  function entry(s) {
    const l = s.label;
    const threats = (l.threats || []).map(t => THREAT[t] || t).join(', ');
    const ids = (l.advisories || []).map(a => a.cve || a.ghsa);
    const idText = ids.length ? ids.slice(0, 2).join(', ') + (ids.length > 2 ? ` +${ids.length - 2}` : '') : '';
    const what = l.kind === 'vulnerable' ? `${threats} · ${idText}`
      : l.kind === 'patched' ? `patched release (fixes ${idText})`
        : 'no published advisory';
    const description = l.kind === 'vulnerable' ? `Known-vulnerable release: ${threats} (${idText}).`
      : l.kind === 'patched' ? `Patched release: fixes ${idText}.`
        : 'Official server with no published advisory.';
    return {
      key: 'real:' + s.key,
      group: GROUPS[(s.measured && s.measured.verdict) || (s.expected === 'PASS' ? 'PASS' : 'FAIL')],
      label: `${s.name} · ${what}`,
      name: s.name,
      url: s.url,
      description,
      longDescription: `${s.url}\nLabel source: ${l.source}.${(l.advisories || []).map(a => `\n${a.ghsa}${a.cve ? ' / ' + a.cve : ''}: ${a.summary}`).join('')}`,
    };
  }

  /** Fill `select` with the real servers; hide `wrapper` outside demo mode. onPick(entry) on change. */
  async function mount(select, wrapper, onPick) {
    const cfg = await fetch('/api/mcs/config').then(r => r.json()).catch(() => ({}));
    if (!cfg.demoMode) { if (wrapper) wrapper.style.display = 'none'; return; }
    const servers = await fetch('/api/mcs/real-demo').then(r => r.json()).catch(() => []);
    const list = servers.map(entry);
    if (cfg.testbedRepo) {
      list.push({
        key: 'case:watcher-real', group: 'Live rug pull (watcher)',
        label: 'mcp-maigret: approved patched code, then a commit restores the vulnerable code',
        name: 'Maigret (watched)', url: `${cfg.testbedRepo.replace(/\/$/, '')}/tree/watcher-real`,
        description: 'Real mcp-maigret code (MIT) on a branch the watcher follows.',
        longDescription: 'Starts as mcp-maigret v1.0.13 (patched). The rug-pull commit replaces it with v1.0.12, the release with CVE-2026-2130.',
      });
    }
    const groups = [...Object.values(GROUPS), 'Live rug pull (watcher)'].filter(g => list.some(e => e.group === g));
    select.innerHTML = '<option value="">— Pick a real MCP server —</option>' + groups.map(g =>
      `<optgroup label="${esc(g)}">${list.filter(e => e.group === g).map(e => `<option value="${esc(e.key)}">${esc(e.label)}</option>`).join('')}</optgroup>`).join('');
    if (wrapper) wrapper.style.display = '';
    select.addEventListener('change', () => {
      const e = list.find(x => x.key === select.value);
      if (e) onPick(e);
    });
  }

  return { mount };
})();
