/**
 * MCP Secure — Scan engine
 * ========================
 * runScan(request, version, onStage) → ScanRecord
 *
 * Runs the orchestrator (ingest → analyzers → policy → triage) and shapes its
 * output into the ScanRecord that the service layer signs, logs and stores.
 *
 * Every analyzer is real or explicitly labelled: remote contract services (AST
 * taint, Model B), built-in stand-ins with engine "heuristic" (Model A until
 * the trained model is served), and slots that did not run are reported as
 * such — the policy then refuses to PASS (ruleset policy-v4).
 *
 * `analyzers` keeps the shape the existing UI renders (one card per slot);
 * `results`, `policy` and `ingest` carry the full contract data.
 */

const { runPipeline, loadRuleset } = require('./orchestrator/pipeline');
const groundTruth = require('./ground_truth');

const THREAT_LABELS = require('../../contracts/threats.json').threats;

function slotDisplayName(s) {
  if (s.health && s.health.display_name) return s.health.display_name;
  return { ast_taint: 'AST taint analyzer', model_b: 'Model B — code classifier', model_a: 'Model A — text classifier', model_c: 'Model C — verification agent', ingest_checks: 'Declared vs discovered tools' }[s.slot] || s.slot;
}

function locationText(f) {
  const l = f.location || {};
  if (!l.file) return 'listing';
  return `${l.file}:${l.line}${l.function ? ` in ${l.function.name}()` : ''}`;
}

/** One UI card per analyze-stage slot, built from contract results and effective scores. */
function legacyAnalyzers(slots, decision) {
  const eff = new Map(decision.effective_findings.map(e => [e.finding_id, e]));
  return slots
    .filter(s => !(s.slot === 'ingest_checks' && s.result.status === 'not_applicable'))
    .map(s => {
      const r = s.result;
      const findings = r.findings || [];
      const engine = (s.health && s.health.engine) || (r.analyzer && r.analyzer.engine) || 'unknown';
      let score = 0;
      let threat = 'none';
      for (const f of findings) {
        const e = eff.get(f.finding_id);
        const value = e ? e.effective_score : f.score;
        if (value > score) { score = value; threat = f.threat; }
      }
      const identity = r.analyzer || {};
      const header = r.status === 'unavailable'
        ? `${s.slot}: not configured — analyzer did not run`
        : r.status === 'error'
          ? `${s.slot}: ERROR — ${r.error}`
          : `engine: ${identity.id} v${identity.version} (${engine}${s.fallbackUsed ? ', built-in stand-in' : ''}) · ${r.status} · ${(r.coverage || {}).units_analyzed || 0}/${(r.coverage || {}).units_total || 0} units · ${String(identity.artifact_hash || '').replace('sha256:', '').slice(0, 12)}…`;
      const lines = findings
        .map(f => {
          const e = eff.get(f.finding_id);
          const shown = e ? e.effective_score : f.score;
          const note = e && e.corroborated_by ? ' [corroborated by AST taint flow]'
            : e && e.rule ? ` [capped ${f.score.toFixed(2)} → ${shown.toFixed(2)}: no AST taint flow]` : '';
          return { shown, text: `${f.summary} — ${locationText(f)} — ${(shown * 100).toFixed(0)}%${note}` };
        })
        .sort((a, b) => b.shown - a.shown)
        .map(x => x.text);
      const empty = r.status === 'not_applicable'
        ? [`not applicable: ${((r.coverage || {}).notes || []).join('; ') || 'nothing this analyzer can read'}`]
        : (r.status === 'ok' || r.status === 'partial') && lines.length === 0 ? ['No findings'] : [];
      return {
        analyzer: s.slot,
        display_name: slotDisplayName(s),
        sublabel: ((s.health && s.health.threats) || []).map(t => (THREAT_LABELS[t] ? THREAT_LABELS[t].label : t).toLowerCase()).join(' · '),
        engine,
        status: r.status,
        required: s.required,
        fallbackUsed: !!s.fallbackUsed,
        threat,
        score: Number(score.toFixed(3)),
        evidence: [header, ...lines, ...empty, ...(((r.coverage || {}).notes) || []).map(n => `note: ${n}`)],
      };
    });
}

// Lines that show WHY a finding was raised, taken from the scanned source at
// scan time (the record keeps no source otherwise). Taint analyzers point at the
// exact sink line; Model B scores whole functions, so its evidence is the lines
// in the function that use an API of the flagged class.
const RISKY_LINE = {
  command_injection: /\b(exec|execSync|execAsync|spawn|spawnSync|execFile|system|popen|subprocess|child_process|execa)\b|shell\s*[:=]\s*(true|True)/,
  code_injection: /\b(eval|exec|Function|compile|runIn\w*Context|__import__|import_module|vm)\b/,
  path_traversal: /\b(open|readFile\w*|writeFile\w*|appendFile\w*|createReadStream|createWriteStream|unlink\w*|readdir\w*|mkdir\w*|rmSync|rm|Path|send_file|sendFile|join)\b/,
  ssrf: /\b(fetch|axios|requests|httpx|urlopen|urllib|got|aiohttp|request)\b/,
  sql_injection: /\b(execute|executemany|query|raw|prepare|cursor)\b|\b(SELECT|INSERT|UPDATE|DELETE)\b/i,
  unsafe_deserialization: /\b(pickle|marshal|yaml\.load|unserialize|deserialize|loads)\b/,
};

function evidenceFor(finding, files) {
  const loc = finding.location || {};
  const file = loc.file && files.get(loc.file);
  if (!file) return null;
  const lines = file.split('\n');
  const at = n => ({ line: n, text: (lines[n - 1] || '').trim().slice(0, 220) });
  const fn = loc.function;
  if (fn && fn.start_line && fn.end_line && (!loc.line || loc.line === fn.start_line) && RISKY_LINE[finding.threat]) {
    const re = RISKY_LINE[finding.threat];
    const hits = [];
    for (let n = fn.start_line; n <= Math.min(fn.end_line, lines.length) && hits.length < 3; n++) {
      if (re.test(lines[n - 1] || '')) hits.push(at(n));
    }
    if (hits.length) return hits;
  }
  return loc.line ? [at(loc.line)] : null;
}

function compactResults(slots, bundle) {
  const files = new Map(((bundle && bundle.files) || []).map(f => [f.path, f.content]));
  return slots.map(s => ({
    slot: s.slot,
    required: s.required,
    kind: s.kind,
    mode: s.mode,
    fallbackUsed: !!s.fallbackUsed,
    display_name: slotDisplayName(s),
    analyzer: s.result.analyzer,
    status: s.result.status,
    error: s.result.error || null,
    coverage: s.result.coverage,
    findings: (s.result.findings || []).map(f => {
      const ev = evidenceFor(f, files);
      return ev ? { ...f, details: { ...(f.details || {}), evidence_lines: ev } } : f;
    }),
  }));
}

// Source of the files behind the verdict, for the side-by-side code view: every
// file with a finding that counted (effective score ≥ the review threshold),
// every file defining a tool whose description is built at runtime, and, for a
// real server with a known advisory, every code file the official fix changed.
// `marks` are the lines to highlight: 'flagged' (a finding), 'review' (a
// coverage gap) or 'fix' (changed by the official fix). Files over
// MAX_VIEW_LINES keep a window around the marks.
const MAX_VIEW_FILES = 8;
const MAX_VIEW_LINES = 1500;
const VIEW_CONTEXT = 40;

function evidenceFiles(bundle, results, decision, reviewMin, fixLines = null) {
  const files = new Map(((bundle && bundle.files) || []).map(f => [f.path, f.content]));
  const counted = new Map((decision.effective_findings || [])
    .filter(e => e.effective_score >= reviewMin).map(e => [e.finding_id, e]));
  const marks = new Map(); // path -> [{line, kind, finding_id, threat, slot, score, text}]
  const add = (p, m) => { if (files.has(p)) (marks.get(p) || marks.set(p, []).get(p)).push(m); };

  for (const s of results) {
    for (const f of s.findings) {
      const e = counted.get(f.finding_id);
      const loc = f.location || {};
      if (!e || !loc.file) continue;
      const lines = new Set(((f.details && f.details.evidence_lines) || []).map(l => l.line).filter(Boolean));
      if (!lines.size && loc.line) lines.add(loc.line);
      for (const line of lines) {
        add(loc.file, { line, kind: 'flagged', finding_id: f.finding_id, threat: f.threat, slot: s.slot, score: e.effective_score });
      }
    }
  }
  for (const t of (bundle && bundle.tools) || []) {
    if (t.description_resolved !== false || !t.file) continue;
    const line = (t.handler && t.handler.start_line) || 1;
    add(t.file, { line, kind: 'review', text: `description of tool '${t.name}' is built at runtime and could not be checked` });
  }

  for (const [p, lines] of Object.entries(fixLines || {})) {
    for (const line of lines) add(p, { line, kind: 'fix' });
  }

  // files with findings first, then review marks, then fix-only files
  const rank = ms => (ms.some(m => m.kind === 'flagged') ? 0 : ms.some(m => m.kind === 'review') ? 1 : 2);
  return [...marks.entries()].sort((a, b) => rank(a[1]) - rank(b[1])).slice(0, MAX_VIEW_FILES).map(([p, ms]) => {
    const all = files.get(p).split('\n');
    let start = 1;
    let end = all.length;
    if (all.length > MAX_VIEW_LINES) {
      const ln = ms.map(m => m.line);
      start = Math.max(1, Math.min(...ln) - VIEW_CONTEXT);
      end = Math.min(all.length, Math.max(Math.max(...ln) + VIEW_CONTEXT, start + 200), start + MAX_VIEW_LINES - 1);
    }
    return {
      path: p,
      start_line: start,
      total_lines: all.length,
      truncated: start > 1 || end < all.length,
      text: all.slice(start - 1, end).join('\n'),
      marks: ms.sort((a, b) => a.line - b.line),
    };
  });
}

/**
 * @param {object} request  { serverId, source, listing, declaredTools }
 * @param {number} [version=1]
 * @param {function} [onStage]
 * @returns {Promise<object>} ScanRecord
 */
async function runScan(request, version = 1, onStage = null) {
  const out = await runPipeline(request, { onStage });
  const { bundle, slots, policy: decision, triage } = out;
  const verdict = decision.verdict;

  const emit = async (stage, status, detail) => {
    if (onStage) await onStage({ ...(detail || {}), stage, status });
  };

  const repoRef = bundle.source.repo_url
    || (bundle.source.kind === 'local' ? `local://${request.listing && request.listing.slug ? request.listing.slug : request.serverId}` : `internal://server/${request.serverId}`);

  // Hashes are only surfaced for blockchain eligibility on PASS (unchanged
  // behaviour; the blockchain decisions are deferred, spec §8). The fingerprint
  // itself always exists and is kept in `subject` for the watcher.
  await emit('fingerprint', 'start', { verdict });
  const snapshot = {
    serverId: request.serverId,
    version,
    repoRef,
    commitSha: verdict === 'PASS' ? bundle.source.commit_sha : null,
    contentFingerprint: verdict === 'PASS' ? bundle.content_fingerprint : null,
    hashesGenerated: verdict === 'PASS',
    blockchainEligible: verdict === 'PASS',
    scannedAt: new Date().toISOString(),
  };
  if (verdict !== 'PASS') {
    snapshot.blockedReason = verdict === 'FAIL'
      ? 'Critical security threats detected during pipeline. Hashes withheld; storage in blockchain blocked.'
      : 'Flagged for review. Hashes withheld until manual clearance.';
  }
  await emit('fingerprint', 'done', {
    hashesGenerated: snapshot.hashesGenerated,
    contentFingerprint: snapshot.contentFingerprint,
    blockedReason: snapshot.blockedReason || null,
  });

  const results = compactResults(slots, bundle);
  const reviewMin = out.ruleset.thresholds.review;
  const truth = groundTruth.find(bundle.source);
  const modelVersionHashes = {};
  for (const s of slots) {
    if (s.result.analyzer && s.result.analyzer.artifact_hash) modelVersionHashes[s.slot] = s.result.analyzer.artifact_hash;
  }

  return {
    snapshot,
    subject: {
      source_kind: bundle.source.kind,
      repo_url: bundle.source.repo_url,
      ref: bundle.source.ref,
      subdir: bundle.source.subdir || null,
      commit_sha: bundle.source.commit_sha,
      content_fingerprint: bundle.content_fingerprint,
    },
    ingest: {
      files: bundle.files.map(f => ({ path: f.path, language: f.language, sha256: f.sha256, size: f.size })),
      tools: bundle.tools.map(t => ({ tool_id: t.tool_id, name: t.name, description: t.description, file: t.file, handler: t.handler, discovered_by: t.discovered_by, description_resolved: t.description_resolved })),
      tool_discovery: bundle.coverage.tool_discovery,
      notes: bundle.coverage.notes,
    },
    analyzers: legacyAnalyzers(slots, decision),
    results,
    evidence_files: evidenceFiles(bundle, results, decision, reviewMin, truth && truth.fix_changed_lines),
    // external label of a known real server; attached after the policy decided
    ground_truth: truth ? groundTruth.assess(truth, verdict, results, decision, reviewMin) : null,
    policy: {
      verdict: decision.verdict,
      reasons: decision.reasons,
      max_effective_score: decision.max_effective_score,
      effective_findings: decision.effective_findings,
    },
    triage: triage ? {
      slot: triage.slot,
      analyzer: triage.result.analyzer,
      status: triage.result.status,
      error: triage.result.error || null,
      recommendation: triage.result.recommendation || null,
      // The service's own notes (out-of-scope threats, confirm-only withholding) and the scope
      // and thresholds it advertised at /v1/health, so the reviewer sees why a finding is
      // "uncertain" instead of reading it as a hesitant model.
      notes: (triage.result.coverage && triage.result.coverage.notes) || [],
      scope: triage.health ? {
        threats: triage.health.threats || null,
        thresholds: triage.health.thresholds || null,
        decisions: triage.health.decisions || null,
      } : null,
      advisory: true,
    } : null,
    verdict,
    hashesGenerated: snapshot.hashesGenerated,
    policyVersion: out.ruleset.policyVersion,
    rulesetHash: out.rulesetHash,
    modelVersionHashes,
  };
}

function currentRuleset() {
  return loadRuleset();
}

module.exports = { runScan, currentRuleset, evidenceFiles };
