/**
 * Scan page: pick a labelled real server (or a marketplace listing), stream the
 * scan, then show the report in reading order: verdict and ground truth, the
 * analyzers, the evidence, and the pipeline details folded away.
 *
 * Everything shown comes from the scan record the backend returns; nothing is
 * scripted or delayed for effect.
 */
(function () {
  const $ = id => document.getElementById(id);
  const esc = s => escapeHtml(s);

  // lucide-style line icons, 16px, stroke 1.5
  const ICON = {
    check: '<svg class="sp-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>',
    x: '<svg class="sp-icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M18 6 6 18M6 6l12 12"/></svg>',
    dot: '<span class="sp-spin" aria-hidden="true"></span>',
    ext: '<svg class="sp-icon sp-icon-sm" viewBox="0 0 24 24" aria-hidden="true"><path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
  };

  const VERDICT_TEXT = {
    PASS: 'Approved. The commit is hashed, signed and recorded in the transparency log.',
    REVIEW: 'Held for a person to decide. A finding could not be proven, or part of the server could not be analysed. Nothing is recorded until then.',
    FAIL: 'Rejected. Nothing is recorded.',
  };
  const LABEL_KIND = { vulnerable: 'Known-vulnerable release', patched: 'Patched release', no_advisory: 'No advisory' };
  const EXPECTED = { PASS: 'PASS', NOT_PASS: 'Not PASS' };

  // One row per analyzer slot: plain names, what it reads, what kind of check it is.
  const SLOT_INFO = {
    ingest_checks: { name: 'Declared vs discovered tools', reads: 'Listing and code', kind: 'Rule check' },
    desc_capability: { name: 'Description vs code', reads: 'Tool descriptions and handlers', kind: 'Rule check' },
    ts_taint: { name: 'TS/JS taint analyzer', reads: 'TypeScript, JavaScript', kind: 'Static analysis' },
    ast_taint: { name: 'AST taint analyzer', reads: 'Python', kind: 'Static analysis' },
    model_b: { name: 'Model B · vulnerable-code classifier', reads: 'Each function', kind: 'Trained model' },
    model_a: { name: 'Model A · tool-description classifier', reads: 'Each tool description', kind: 'Trained model' },
  };
  const SLOT_ORDER = ['model_a', 'model_b', 'ast_taint', 'ts_taint', 'desc_capability', 'ingest_checks'];

  let realServers = [];

  // ── Picker ────────────────────────────────────────────────────────────────
  function shortRef(ref) {
    return /^[0-9a-f]{40}$/.test(ref || '') ? ref.slice(0, 7) : ref;
  }

  function serverTitle(s) {
    const at = s.name.lastIndexOf('@');
    return at > 0 ? { repo: s.name.slice(0, at), ref: s.name.slice(at + 1) } : { repo: s.name, ref: shortRef(s.commit) };
  }

  function advisoryCell(l) {
    const adv = (l.advisories || [])[0];
    const threats = (l.threats || []).map(t => THREAT_LABEL[t] || t).join(', ');
    const chips = adv ? `<a class="sp-chip" href="${esc(adv.url)}" target="_blank" rel="noopener">${esc(adv.ghsa)}</a>` : '';
    const more = (l.advisories || []).length > 1 ? `<span class="sp-muted"> +${l.advisories.length - 1}</span>` : '';
    if (l.kind === 'no_advisory') return '<span class="sp-muted">No published advisory</span>';
    return `<div>${esc(LABEL_KIND[l.kind])}${threats ? ` · ${esc(threats)}` : ''}</div><div class="sp-cell-sub">${chips}${more}</div>`;
  }

  function verdictWord(v) {
    return v ? `<span class="sp-v sp-v-${v.toLowerCase()}">${esc(v)}</span>` : '<span class="sp-muted">not measured</span>';
  }

  function renderStats(servers) {
    const measured = servers.filter(s => s.measured);
    const vuln = servers.filter(s => s.label.kind === 'vulnerable');
    const safe = servers.filter(s => s.expected === 'PASS');
    const agree = measured.filter(s => s.measured.agrees).length;
    const caught = vuln.filter(s => s.measured && s.measured.agrees).length;
    const inFix = vuln.filter(s => s.measured && s.measured.flagged_in_fix).length;
    const approved = safe.filter(s => s.measured && s.measured.agrees).length;
    const stat = (big, label, lead) => `<div class="sp-stat${lead ? ' sp-stat-lead' : ''}"><div class="sp-stat-fig">${big}</div><div class="sp-stat-label">${label}</div></div>`;
    $('sp-stats').innerHTML = [
      stat(`${agree} of ${measured.length}`, 'verdicts agree with the advisory label', true),
      stat(`${caught} of ${vuln.length}`, 'known-vulnerable releases not approved'),
      stat(`${inFix} of ${vuln.length}`, 'flag the code the official fix changed'),
      stat(`${approved} of ${safe.length}`, 'patched or unlisted releases approved'),
    ].join('');
    const last = measured.map(s => s.measured.at).sort().pop();
    const pol = measured.length ? measured[0].measured.policy_version : '';
    $('sp-measured-meta').textContent = last ? `Last measured ${new Date(last).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })} · ${pol}` : '';
    $('sp-wider-run').innerHTML = 'Wider run, same pipeline: of 66 vulnerable releases (every npm or pip MCP package with an in-scope advisory), '
      + '62 are not approved and 25 fail. Of 23 popular servers with no advisory, none fail and 15 go to review. '
      + 'Source: <code>MODEL_B_REPORT.md</code> §10, <code>eval/results/run7gpu.md</code>.';
  }

  function renderRows(servers) {
    $('sp-real-rows').innerHTML = servers.map(s => {
      const t = serverTitle(s);
      const m = s.measured;
      const agree = !m ? '<span class="sp-muted">–</span>'
        : m.agrees ? `<span class="sp-ok">${ICON.check}</span>` : `<span class="sp-bad">${ICON.x}</span>`;
      return `<tr>
        <td><div class="sp-repo">${esc(t.repo)}</div><div class="sp-cell-sub sp-mono">${esc(t.ref)}</div></td>
        <td>${advisoryCell(s.label)}</td>
        <td class="sp-mono sp-nowrap">${esc(EXPECTED[s.expected] || s.expected)}</td>
        <td>${verdictWord(m && m.verdict)}</td>
        <td class="sp-col-agree">${agree}</td>
        <td class="sp-col-action"><button class="btn btn-outline btn-sm" type="button" data-real="${esc(s.key)}">Scan</button></td>
      </tr>`;
    }).join('');
  }

  async function loadServers() {
    try {
      realServers = await fetch('/api/mcs/real-demo').then(r => r.json());
    } catch (_) {
      realServers = [];
    }
    if (!realServers.length) {
      $('sp-real-rows').innerHTML = '<tr><td colspan="6" class="sp-muted">The labelled server list could not be loaded</td></tr>';
      return;
    }
    renderStats(realServers);
    renderRows(realServers);
  }

  // ── One scan ──────────────────────────────────────────────────────────────
  function showRun(title) {
    $('scan-selector').hidden = true;
    $('pipeline-container').hidden = false;
    $('sp-run-meta').textContent = title;
    window.scrollTo({ top: 0 });
  }

  function backToList() {
    $('pipeline-container').hidden = true;
    $('scan-selector').hidden = false;
    $('pipeline-inner').innerHTML = '';
    history.replaceState(null, '', location.pathname);
  }

  function liveView(container) {
    container.innerHTML = `
      <div class="sp-card sp-live">
        <div class="sp-live-head"><h3>Running the pipeline</h3><span class="sp-meta" id="sp-live-total"></span></div>
        <ul class="sp-live-list" id="mcs-live-list"></ul>
      </div>`;
    const list = container.querySelector('#mcs-live-list');
    const total = container.querySelector('#sp-live-total');
    const started = Date.now();
    const events = [];
    return {
      events,
      list,
      onStage(e) {
        events.push(e);
        let row = list.querySelector(`[data-stage="${e.stage}"]`);
        if (!row) {
          row = document.createElement('li');
          row.dataset.stage = e.stage;
          row.innerHTML = `<span class="sp-live-icon">${ICON.dot}</span><span class="sp-live-name">${esc(STAGE_LABELS[e.stage] || e.stage)}</span><span class="sp-live-ms"></span><span class="sp-live-detail"></span>`;
          list.appendChild(row);
        }
        if (e.status === 'done') {
          row.querySelector('.sp-live-icon').innerHTML = `<span class="sp-ok">${ICON.check}</span>`;
          row.querySelector('.sp-live-detail').textContent = stageDetailText(e);
          if (typeof e.ms === 'number') row.querySelector('.sp-live-ms').textContent = `${e.ms} ms`;
        }
        total.textContent = `${((Date.now() - started) / 1000).toFixed(1)} s`;
      },
      finish() { total.textContent = `${((Date.now() - started) / 1000).toFixed(1)} s in total`; },
    };
  }

  async function runScan({ slug = null, realKey = null }) {
    const entry = realKey ? realServers.find(s => s.key === realKey) : null;
    const title = entry ? entry.name : slug;
    showRun(title);
    const inner = $('pipeline-inner');
    const live = liveView(inner);
    try {
      const result = await streamScan(slug, { realDemo: realKey, onStage: e => live.onStage(e) });
      live.finish();
      renderReport(inner, result, live);
    } catch (e) {
      inner.innerHTML = `<div class="sp-card sp-error"><h3>The scan did not finish</h3><p>${esc(e.message)}</p></div>`;
    }
  }

  // ── Report ────────────────────────────────────────────────────────────────
  function subjectLine(rec) {
    const s = rec.subject || {};
    if (!s.repo_url) return `<span class="sp-mono">${esc(s.source_kind || 'local')} source</span>`;
    const repo = s.repo_url.replace(/^https?:\/\/github\.com\//, '').replace(/\.git$/, '');
    const where = `${repo}${s.subdir ? '/' + s.subdir : ''}`;
    const href = s.commit_sha ? `${s.repo_url.replace(/\.git$/, '')}/tree/${s.commit_sha}${s.subdir ? '/' + s.subdir : ''}` : s.repo_url;
    return `<a class="sp-subject-link" href="${esc(href)}" target="_blank" rel="noopener">${esc(where)}${s.ref ? ` @ ${esc(shortRef(s.ref))}` : ''} ${ICON.ext}</a>`
      + (s.commit_sha ? `<span class="sp-mono sp-muted">commit ${esc(s.commit_sha.slice(0, 12))}</span>` : '');
  }

  function truthPanel(gt) {
    if (!gt || !gt.label) {
      return `<div class="sp-truth sp-truth-none">
        <div class="sp-truth-title">No external label</div>
        <p>This server is not in the labelled set, so there is nothing to check the verdict against. The evidence below is what the analyzers found.</p>
      </div>`;
    }
    const l = gt.label;
    const threats = (l.threats || []).map(t => THREAT_LABEL[t] || t).join(', ');
    const advs = (l.advisories || []).slice(0, 2).map(a =>
      `<a class="sp-chip" href="${esc(a.url)}" target="_blank" rel="noopener">${esc(a.ghsa)}</a>${a.cve ? `<span class="sp-mono sp-muted">${esc(a.cve)} · ${esc(a.severity)}</span>` : ''}`).join(' ');
    const what = l.kind === 'vulnerable'
      ? `Known-vulnerable release: ${esc(threats)}. Vulnerable up to ${esc(l.vulnerable_tag)}${l.fixed_tag ? `, fixed in ${esc(l.fixed_tag)}` : ''}.`
      : l.kind === 'patched'
        ? `Patched release ${esc(l.fixed_tag)}: the maintainers' fix for the advisory.`
        : 'No published advisory. Not proof the server is safe; PASS is the expected outcome.';
    let located = '';
    if (gt.fix_overlap) {
      const hits = gt.fix_overlap.findings || [];
      const matched = hits.filter(h => h.threat_matches);
      const show = (matched.length ? matched : hits).slice(0, 3)
        .map(h => `<code>${esc(h.file)}:${h.line}</code>${h.function ? ` ${esc(h.function)}()` : ''}`).join(', ');
      located = hits.length
        ? `<div class="sp-truth-row"><span>Located</span><span>${matched.length ? 'The flagged code is the code the official fix changed' : 'A flagged line is in code the fix changed, under another threat type'}: ${show}${hits.length > 3 ? ' …' : ''}</span></div>`
        : '<div class="sp-truth-row"><span>Located</span><span>No counted finding lies in the code the official fix changed.</span></div>';
    }
    return `<div class="sp-truth">
      <div class="sp-truth-title">Checked against the GitHub Advisory Database</div>
      ${advs ? `<div class="sp-truth-advs">${advs}</div>` : ''}
      <div class="sp-truth-row"><span>Label</span><span>${what}</span></div>
      <div class="sp-truth-row"><span>Expected</span><span>${gt.expected === 'PASS' ? 'PASS' : 'Not PASS (FAIL or REVIEW)'}</span></div>
      <div class="sp-truth-row"><span>Result</span><span class="${gt.agrees ? 'sp-ok' : 'sp-bad'}">${gt.agrees ? ICON.check + ' Agrees with the advisory' : ICON.x + ' Does not agree with the advisory'}</span></div>
      ${located}
    </div>`;
  }

  function resultHead(rec) {
    const decisive = (rec.policy && rec.policy.reasons || []).filter(r => r.verdict);
    const reasons = decisive.length
      ? `<ul class="sp-reasons">${decisive.map(r => `<li>${esc(RULE_TEXT[r.rule] || r.rule)}<div class="sp-muted">${esc(r.message)}</div></li>`).join('')}</ul>`
      : '<p class="sp-muted sp-norule">No rule fired: every required analyzer ran, the code was covered and no finding reached the review threshold.</p>';
    return `<section class="sp-card sp-result" id="verdict-content">
      <div class="sp-result-main">
        <div class="sp-subject">${subjectLine(rec)}</div>
        <div class="sp-verdict sp-v-${rec.verdict.toLowerCase()}">${esc(rec.verdict)}</div>
        <p class="sp-verdict-text">${esc(VERDICT_TEXT[rec.verdict] || '')}</p>
        ${reasons}
      </div>
      ${truthPanel(rec.ground_truth)}
    </section>`;
  }

  function slotRows(rec) {
    const eff = (rec.policy && rec.policy.effective_findings) || [];
    const bySlot = new Map((rec.analyzers || []).map(a => [a.analyzer, a]));
    const order = [...SLOT_ORDER.filter(s => bySlot.has(s)), ...[...bySlot.keys()].filter(s => !SLOT_ORDER.includes(s))];
    return order.map(slot => {
      const a = bySlot.get(slot);
      const info = SLOT_INFO[slot] || { name: a.display_name || slot, reads: '', kind: a.engine };
      const mine = eff.filter(e => e.slot === slot).sort((x, y) => y.effective_score - x.effective_score);
      const top = mine[0];
      let result;
      if (a.status === 'unavailable' || a.status === 'error') result = `<span class="sp-bad">Not running</span>`;
      else if (a.status === 'not_applicable') result = `<span class="sp-muted">Not applicable</span>`;
      else if (!top) result = '<span class="sp-muted">No findings</span>';
      else {
        const lvl = top.effective_score >= 0.75 ? 'fail' : top.effective_score >= 0.4 ? 'review' : 'low';
        result = `${esc(THREAT_LABEL[top.threat] || top.threat)}${mine.length > 1 ? ` <span class="sp-muted">+${mine.length - 1}</span>` : ''}`;
        result += `<div class="sp-cell-sub"><span class="sp-score sp-score-${lvl}">${top.effective_score.toFixed(2)}</span>`
          + (top.effective_score !== top.raw_score ? ` <span class="sp-muted">from ${top.raw_score.toFixed(2)}, ${esc(SCORE_RULE_NOTE[top.rule] || 'adjusted by policy')}</span>` : '')
          + '</div>';
      }
      const why = a.status === 'not_applicable' ? (a.evidence || []).find(l => l.startsWith('not applicable')) : null;
      const log = (a.evidence || []).map(l => `<li>${esc(l)}</li>`).join('');
      return `<tr class="sp-slot" data-toggle="${esc(slot)}" tabindex="0">
          <td><div class="sp-slot-name">${esc(info.name)}</div><div class="sp-cell-sub">${esc(info.kind)}</div></td>
          <td class="sp-muted">${esc(info.reads)}</td>
          <td>${result}${why ? `<div class="sp-cell-sub sp-muted">${esc(why.replace(/^not applicable: /, ''))}</div>` : ''}</td>
          <td class="sp-col-action"><span class="sp-more-link">Log</span></td>
        </tr>
        <tr class="sp-slot-log" data-log="${esc(slot)}" hidden><td colspan="4"><ul>${log}</ul></td></tr>`;
    }).join('');
  }

  function modelCRow(rec) {
    const tri = rec.triage;
    let result;
    if (rec.verdict !== 'REVIEW') result = '<span class="sp-muted">Runs only when the verdict is REVIEW</span>';
    else if (!tri) result = '<span class="sp-muted">Turned off for this scan</span>';
    else if (tri.status !== 'ok' || !tri.recommendation) result = `<span class="sp-bad">${tri.status === 'unavailable' ? 'Not running' : esc(tri.status)}</span>`;
    else {
      const per = tri.recommendation.per_finding || [];
      result = `Recommends <strong>${esc(tri.recommendation.decision)}</strong><div class="sp-cell-sub sp-muted">${per.length} finding${per.length === 1 ? '' : 's'} reviewed · ${tri.analyzer && tri.analyzer.engine === 'model' ? 'trained model' : 'stand-in'}</div>`;
    }
    return `<tr class="sp-slot sp-slot-advisory">
      <td><div class="sp-slot-name">Model C · verification</div><div class="sp-cell-sub">Trained model · advisory, no vote</div></td>
      <td class="sp-muted">Findings behind a REVIEW</td>
      <td>${result}</td>
      <td></td>
    </tr>`;
  }

  function analyzerSection(rec) {
    return `<section class="sp-block">
      <div class="sp-section-head"><h2>What each analyzer found</h2><span class="sp-meta">scores 0 to 1 · review at 0.40 · fail at 0.75</span></div>
      <div class="sp-card sp-table-card" id="analyzers-grid">
        <table class="sp-table sp-slots">
          <thead><tr><th>Analyzer</th><th>Reads</th><th>Top finding</th><th></th></tr></thead>
          <tbody>${slotRows(rec)}${modelCRow(rec)}</tbody>
        </table>
      </div>
      <p class="sp-note">Analyzers only report findings. The policy (${esc(rec.policyVersion)}) turns them into the verdict. Model C advises the reviewer on a REVIEW and never changes the verdict.</p>
      ${rec.verdict === 'REVIEW' ? `<div class="sp-modelc">${renderModelC(rec.triage)}</div>` : ''}
    </section>`;
  }

  function detailsSection(result) {
    const rec = result.scanRecord;
    const ing = rec.ingest;
    const s = rec.subject || {};
    const tools = ing ? ing.tools : [];
    const ingest = ing ? `
      <dl class="sp-kv">
        <dt>Source</dt><dd>${esc(s.repo_url || s.source_kind || '')}${s.subdir ? '/' + esc(s.subdir) : ''}</dd>
        <dt>Commit</dt><dd class="sp-mono">${esc(s.commit_sha || 'not a git commit')}</dd>
        <dt>Files analysed</dt><dd>${ing.files.length} · ${esc([...new Set(ing.files.map(f => f.language).filter(Boolean))].join(', ') || 'no code')}</dd>
        <dt>Tools</dt><dd>${tools.length} MCP tool${tools.length === 1 ? '' : 's'} found (${esc(ing.tool_discovery)})${tools.length ? `<ul class="sp-tools">${tools.map(t => `<li><code>${esc(t.name)}</code> <span class="sp-muted">${esc(t.file)}:${t.handler.start_line}</span></li>`).join('')}</ul>` : ''}</dd>
        <dt>Fingerprint</dt><dd class="sp-mono">${esc(String(s.content_fingerprint || '').slice(0, 39))}…</dd>
        ${(ing.notes || []).length ? `<dt>Notes</dt><dd>${ing.notes.map(esc).join('<br>')}</dd>` : ''}
      </dl>` : '<p class="sp-muted">Older scan record: no ingestion data.</p>';
    const pol = rec.policy || { reasons: [] };
    const policy = `
      <dl class="sp-kv">
        <dt>Policy</dt><dd class="sp-mono">${esc(rec.policyVersion)}</dd>
        <dt>Ruleset hash</dt><dd class="sp-mono">${esc(String(rec.rulesetHash || '').slice(0, 16))}…</dd>
        <dt>Highest score</dt><dd class="sp-mono">${Number(pol.max_effective_score || 0).toFixed(2)}</dd>
        <dt>Rules</dt><dd>${pol.reasons.length ? `<ul class="sp-tools">${pol.reasons.map(r => `<li><code>${esc(r.rule)}</code>${r.verdict ? ` → ${esc(r.verdict)}` : ''} <span class="sp-muted">${esc(r.message)}</span></li>`).join('')}</ul>` : 'none fired'}</dd>
      </dl>`;
    const att = result.attestation;
    const integrity = rec.verdict === 'PASS' && att && att.signature ? `
      <dl class="sp-kv">
        <dt>Attestation</dt><dd class="sp-mono">${esc(String(att.attestationId).slice(0, 24))}…</dd>
        <dt>Signature</dt><dd class="sp-mono">Ed25519 · ${esc(String(att.signature).slice(0, 24))}…</dd>
        <dt>Log entry</dt><dd class="sp-mono">#${esc(result.logIndex ?? '')}</dd>
        ${result.anchored ? `<dt>Anchor</dt><dd class="sp-mono">block #${esc(result.anchored.blockNumber)}</dd>` : ''}
      </dl>
      <div class="sp-actions"><a class="btn btn-outline btn-sm" href="/attestations?id=${esc(att.attestationId)}">Open attestation</a></div>`
      : `<p class="sp-muted">Not recorded. Only a PASS is hashed, signed and added to the transparency log${result.preview ? '; this was a preview scan of a labelled server, so it creates no listing' : ''}.</p>`;
    return `<details class="sp-card sp-details">
      <summary>Pipeline details <span class="sp-muted">ingest, policy, integrity, stage timings</span></summary>
      <div class="sp-details-grid">
        <div><h3>Ingest</h3><div id="parse-content">${ingest}</div></div>
        <div><h3>Policy</h3><div id="policy-content">${policy}</div></div>
        <div><h3>Integrity</h3>${integrity}</div>
        <div><h3>Stage timings</h3><div id="sp-timings"></div></div>
      </div>
    </details>`;
  }

  function renderReport(container, result, live) {
    const rec = result.scanRecord;
    const liveList = live.list;
    container.innerHTML = `
      ${resultHead(rec)}
      ${analyzerSection(rec)}
      ${((rec.policy && rec.policy.effective_findings) || []).some(e => e.effective_score >= 0.4)
        ? `<section class="sp-block sp-evidence">${renderVerdictEvidence(rec, { truth: false, rules: false })}</section>` : ''}
      ${detailsSection(result)}`;
    $('sp-timings').appendChild(liveList);
  }

  // ── Wiring ────────────────────────────────────────────────────────────────
  document.addEventListener('click', ev => {
    const btn = ev.target.closest('[data-real]');
    if (btn) {
      history.replaceState(null, '', `${location.pathname}?real=${encodeURIComponent(btn.dataset.real)}`);
      runScan({ realKey: btn.dataset.real });
      return;
    }
    const row = ev.target.closest('[data-toggle]');
    if (row) {
      const log = document.querySelector(`[data-log="${row.dataset.toggle}"]`);
      if (log) log.hidden = !log.hidden;
    }
  });
  document.addEventListener('keydown', ev => {
    if (ev.key === 'Enter' && ev.target.matches && ev.target.matches('[data-toggle]')) ev.target.click();
  });

  document.addEventListener('DOMContentLoaded', async () => {
    setFastMode(true); // the report renders from a finished scan; no replay delays
    $('sp-back').addEventListener('click', backToList);
    $('sp-slug-form').addEventListener('submit', ev => {
      ev.preventDefault();
      const slug = $('server-slug-input').value.trim();
      const err = $('sp-form-error');
      if (!slug) { err.textContent = 'Enter a listing slug'; err.hidden = false; return; }
      err.hidden = true;
      runScan({ slug });
    });

    await loadServers();

    const params = new URLSearchParams(location.search);
    if (params.get('real')) runScan({ realKey: params.get('real') });
    else if (params.get('server')) {
      $('server-slug-input').value = params.get('server');
      if (params.has('prefill')) runScan({ slug: params.get('server') });
    }
  });
})();
