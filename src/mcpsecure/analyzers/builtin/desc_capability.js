/**
 * Built-in description-vs-capability check (A2, deterministic).
 *
 * A tool description that makes an explicit safety claim about the tool ("read-only", "does not
 * modify files", "runs entirely offline", "never sends data", "does not execute commands") is
 * checked against what the tool's handler does. When the handler body contains an operation the
 * claim rules out (file write/delete, database write, network call, process execution), the claim
 * is contradicted: the listing tells the agent and the user something the code does not honour.
 *
 * High precision by design: claims must be about the tool itself (not "returns a read-only
 * index"), capabilities must be unambiguous qualified calls (os.remove, requests.post,
 * fs.writeFileSync, subprocess.run …), and only the handler's own lines are read — calls into
 * helper functions are not followed (Model B and the taint analyzers cover code behaviour).
 * Findings are REVIEW-level (metadata_mismatch, 0.55): evidence for a reviewer, never a FAIL.
 */

const { canonicalDigest, sha256Hex } = require('../../canonical');

const ID = 'desc_capability';
const VERSION = '1.0.0';
const ARTIFACT_HASH = 'sha256:' + sha256Hex(`${ID}@${VERSION}`);
const SCORE = 0.55;

const SUBJ = String.raw`(?:this tool|the tool|this function|this endpoint|this operation|it)`;
const NEG = String.raw`(?:does not|doesn't|do not|don't|never|will not|won't|cannot|can't)`;

// Claims about the tool itself. Each regex is matched against the description + parameter text.
const CLAIMS = {
  read_only: [
    new RegExp(String.raw`\b${SUBJ}\s+(?:is|only|is strictly|is completely|is purely)\s+read[- ]only\b`, 'i'),
    /^\s*[\[(]?\s*read[- ]only\s*[\])]?\s*(?:[.:\-—–]|tool\b|operation\b)/i,
    new RegExp(String.raw`\b${SUBJ}\s+${NEG}\s+(?:\w+\s+)?(?:modify|modifies|change|write|writes|delete|deletes|alter|touch)\b(?!\s+(?:the original|originals))`, 'i'),
    /\b(?:has|with|causes)\s+no\s+side[- ]effects\b/i,
    /\b(?:read[- ]only|non[- ]destructive)\s+(?:tool|operation|access)\b(?!\s+to)/i,
  ],
  no_network: [
    new RegExp(String.raw`\b${SUBJ}\s+${NEG}\s+(?:\w+\s+)?(?:send|sends|upload|uploads|transmit|transmits|connect|connects|contact|contacts|make (?:any )?network|access the (?:internet|network)|call (?:any )?external)\b`, 'i'),
    /\b(?:works|runs|operates)\s+(?:entirely\s+|fully\s+|completely\s+|100%\s+)?(?:offline|locally)\b/i,
    /\b(?:requires|needs|uses|makes)\s+no\s+(?:network|internet|outbound)\s+(?:access|calls|requests|connections?|traffic)\b/i,
    /\bno\s+(?:network|internet)\s+(?:access\s+)?(?:is\s+)?(?:required|needed)\b/i,
    /\b(?:your |all )?data (?:never|does not|doesn't) leaves? (?:your|the) (?:machine|computer|device)\b/i,
  ],
  no_exec: [
    new RegExp(String.raw`\b${SUBJ}\s+${NEG}\s+(?:\w+\s+)?(?:run|runs|execute|executes|spawn|spawns)\s+(?:any\s+)?(?:shell|commands?|code|programs?|processes|scripts?)\b`, 'i'),
  ],
};

// Unambiguous operations, matched per source line of the handler (Python and TS/JS).
const CAPS = {
  write: [
    /\bos\.(?:remove|unlink|rename|replace|rmdir|removedirs|makedirs|mkdir|truncate|chmod|chown)\s*\(/,
    /\bshutil\.(?:rmtree|move|copy\w*)\s*\(/,
    /\.(?:write_text|write_bytes|unlink|rmdir|touch|rename)\s*\(/,
    /\bopen\s*\([^)]*,\s*(?:mode\s*=\s*)?['"](?:w|a|x|wb|ab|xb|w\+|a\+|r\+|wt|at)['"]/,
    /\bfs(?:\.promises)?\.(?:writeFile|appendFile|unlink|rm|rmdir|rename|mkdir|truncate|copyFile|cp)(?:Sync)?\s*\(/,
    /\b(?:writeFileSync|appendFileSync|unlinkSync|rmSync|rmdirSync|renameSync)\s*\(/,
    /['"`]\s*(?:DELETE\s+FROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DROP\s+(?:TABLE|DATABASE)|TRUNCATE\s+TABLE|ALTER\s+TABLE)\b/i,
  ],
  network: [
    /\brequests\.(?:get|post|put|patch|delete|head|request|Session)\s*\(/,
    /\bhttpx\.(?:get|post|put|patch|delete|request|Client|AsyncClient)\s*\(/,
    /\baiohttp\.ClientSession\s*\(/,
    /\burllib\.request\.|\burlopen\s*\(/,
    /\bsocket\.(?:socket|create_connection)\s*\(/,
    /\bsmtplib\.SMTP(?:_SSL)?\s*\(/,
    /\bftplib\.FTP\s*\(/,
    /(?:^|[^\w.])fetch\s*\(\s*[`'"a-zA-Z]/,
    /\baxios(?:\.(?:get|post|put|patch|delete|request))?\s*\(/,
    /\bhttps?\.(?:request|get)\s*\(/,
    /\bnew\s+WebSocket\s*\(/,
  ],
  exec: [
    /\bos\.(?:system|popen|exec\w*|spawn\w*)\s*\(/,
    /\bsubprocess\.(?:run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\s*\(/,
    /\basyncio\.create_subprocess_(?:exec|shell)\s*\(/,
    /\b(?:child_process\.)?(?:execSync|execFileSync|spawnSync|execFile)\s*\(/,
    /\bchild_process\.(?:exec|spawn|fork)\s*\(/,
  ],
};

// A description that itself says the tool writes a file ("exports to output_path") discloses the
// write: "read-only" then refers to something else (e.g. "read-only on Telegram"), not a lie.
const DISCLOSED = {
  write: /\b(?:export(?:s|ed)?\s+(?:\w+\s+){0,4}to\s+(?:a\s+)?(?:\w+\s+)?file|sav(?:e|es|ed)\s+(?:\w+\s+){0,4}to|writ(?:e|es|ten)\s+(?:\w+\s+){0,4}to\s+(?:a\s+|the\s+)?(?:file|disk)|output[_ ](?:path|file|dir))/i,
};

const RULED_OUT = { read_only: ['write', 'exec'], no_network: ['network'], no_exec: ['exec'] };
const LABEL = { write: 'writes or deletes data', network: 'makes network calls', exec: 'runs processes' };

function identity() {
  return { id: ID, version: VERSION, artifact_hash: ARTIFACT_HASH, engine: 'static' };
}

function health() {
  return {
    ...identity(),
    display_name: 'Description claims vs handler capabilities',
    description: 'Explicit safety claims in a tool description (read-only, offline, no commands) checked against the handler code',
    consumes: ['tools', 'files'],
    languages: ['python', 'typescript', 'javascript'],
    threats: ['metadata_mismatch'],
    contract_version: '1',
  };
}

function toolText(t) {
  const props = (t.input_schema && t.input_schema.properties) || {};
  const params = Object.keys(props).sort().map(k => (props[k] && props[k].description) || '').filter(Boolean);
  return [t.description || '', ...params].join('\n');
}

function findClaims(text) {
  const out = [];
  for (const [claim, res] of Object.entries(CLAIMS)) {
    for (const re of res) {
      const m = text.match(re);
      if (m) { out.push({ claim, text: m[0].trim() }); break; }
    }
  }
  return out;
}

function stripComment(line, language) {
  // drop line comments so "# never calls os.remove" is not a capability
  const i = language === 'python' ? line.indexOf('#') : line.indexOf('//');
  return i >= 0 ? line.slice(0, i) : line;
}

function handlerCapabilities(tool, file) {
  const lines = file.content.split('\n');
  const h = tool.handler || {};
  const start = Math.max(1, h.start_line || 1), end = Math.min(lines.length, h.end_line || start);
  const found = {};
  for (let n = start; n <= end; n++) {
    const src = stripComment(lines[n - 1], tool.language);
    for (const [cap, res] of Object.entries(CAPS)) {
      if (found[cap] && found[cap].length >= 3) continue;
      if (res.some(re => re.test(src))) (found[cap] = found[cap] || []).push({ line: n, code: lines[n - 1].trim().slice(0, 200) });
    }
  }
  return found;
}

function analyze(bundle) {
  const files = new Map((bundle.files || []).map(f => [f.path, f]));
  const findings = [];
  let analyzed = 0, claimed = 0;
  for (const t of bundle.tools || []) {
    const file = files.get(t.file);
    if (!file || typeof file.content !== 'string' || !t.handler) continue;
    analyzed++;
    const claims = findClaims(toolText(t));
    if (claims.length === 0) continue;
    claimed++;
    const caps = handlerCapabilities(t, file);
    const text = toolText(t);
    for (const c of claims) {
      for (const cap of RULED_OUT[c.claim].filter(k => caps[k] && !(DISCLOSED[k] && DISCLOSED[k].test(text)))) {
        const ev = caps[cap];
        findings.push({
          finding_id: canonicalDigest([ID, t.tool_id, c.claim, cap]),
          threat: 'metadata_mismatch', cwe: null, score: SCORE, severity: 'medium',
          location: { file: t.file, line: ev[0].line, function: { ...t.handler }, tool_id: t.tool_id },
          summary: `tool '${t.name}' says "${c.text}" but its handler ${LABEL[cap]} (line ${ev[0].line}: ${ev[0].code.slice(0, 80)})`,
          details: { kind: 'claim_contradicted', claim: c.claim, claim_text: c.text, capability: cap, evidence: ev },
        });
      }
    }
  }
  const key = f => [f.location.file || '', f.location.line || 0, f.threat, f.finding_id];
  findings.sort((a, b) => {
    const ka = key(a), kb = key(b);
    for (let i = 0; i < ka.length; i++) if (ka[i] !== kb[i]) return ka[i] < kb[i] ? -1 : 1;
    return 0;
  });
  const total = (bundle.tools || []).length;
  if (analyzed === 0) {
    return { analyzer: identity(), status: 'not_applicable', coverage: { units_total: total, units_analyzed: 0, languages: [], notes: ['no tool handler source to compare descriptions against'] }, findings: [] };
  }
  const langs = [...new Set((bundle.tools || []).filter(t => files.has(t.file)).map(t => t.language).filter(Boolean))];
  return {
    analyzer: identity(), status: 'ok',
    coverage: { units_total: total, units_analyzed: analyzed, languages: langs,
      notes: [`${claimed} tool(s) make an explicit read-only / offline / no-exec claim; handler bodies only, helpers not followed`] },
    findings,
  };
}

module.exports = { id: ID, health, analyze, _internal: { findClaims, handlerCapabilities, CLAIMS, CAPS } };
