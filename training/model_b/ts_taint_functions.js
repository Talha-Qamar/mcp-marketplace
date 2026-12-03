#!/usr/bin/env node
// Run the TS/JS taint analyzer on single functions, every parameter treated as tainted input.
// Used by build_v83.py to confirm Model B false alarms: no flow from parameters to a sink.
//   node training/model_b/ts_taint_functions.js <in.jsonl> <out.jsonl>
// in:  {"id", "language": "typescript"|"javascript", "code"} per line
// out: {"id", "ok": bool, "findings": [{"threat", "severity"}], "error"?}
'use strict';
const fs = require('fs');
const path = require('path');
const ts = require(path.join(__dirname, '..', '..', 'src', 'mcpsecure', 'analyzers', 'builtin', 'ts_taint.js'));

// Wild functions are extracted without their file's imports, so sinks like execSync(...) can't be
// resolved. Prepend the usual imports so bare sink names resolve to their modules.
const PREAMBLE = [
  'const child_process = require("child_process"); const cp = child_process;',
  'const { exec, execSync, spawn, spawnSync, execFile, execFileSync, fork } = require("child_process");',
  'const fs = require("fs"); const fsp = require("fs/promises"); const fse = require("fs-extra");',
  'const { readFile, readFileSync, writeFile, writeFileSync, createReadStream, createWriteStream, unlink, unlinkSync, rm, rmSync, readdir, readdirSync, mkdir, mkdirSync, stat, statSync, access, appendFile, copyFile, rename } = require("fs");',
  'const path = require("path"); const axios = require("axios"); const got = require("got"); const vm = require("vm");',
  'const { execa, execaSync, execaCommand } = require("execa");',
].join('\n');
const PRE_LINES = PREAMBLE.split('\n').length;

const [, , inPath, outPath] = process.argv;
const out = fs.createWriteStream(outPath);
for (const line of fs.readFileSync(inPath, 'utf8').split('\n')) {
  if (!line.trim()) continue;
  const r = JSON.parse(line);
  const file = r.language === 'typescript' ? 'f.ts' : 'f.js';
  const n = r.code.split('\n').length;
  const bundle = {
    files: [{ path: file, language: r.language, content: PREAMBLE + '\n' + r.code }],
    tools: [{ tool_id: 't', name: 'fn', file, handler: { start_line: PRE_LINES + 1, end_line: PRE_LINES + n } }],
  };
  try {
    const res = ts.analyze(bundle);
    out.write(JSON.stringify({ id: r.id, ok: true, status: res.status,
      findings: res.findings.map(f => ({ threat: f.threat, severity: f.severity })) }) + '\n');
  } catch (e) {
    out.write(JSON.stringify({ id: r.id, ok: false, error: String(e).slice(0, 200), findings: [] }) + '\n');
  }
}
out.end();
