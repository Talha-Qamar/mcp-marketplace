/**
 * Which locally served models a test can count on (not a test file itself:
 * `npm test` runs test/*.test.js only).
 *
 * Model A and Model B are both required analyzers on final1/models-abc. A test
 * that expects demo verdicts (PASS for weather-tools, …) needs both: without
 * either one every scan is a fail-closed REVIEW, and queued submissions wait
 * MCS_ANALYZER_WAIT_MS (5 min) for the missing service before scanning.
 * Model A counts as present when its venv and weights exist, or when it is
 * turned off (MCS_ENABLE_MODEL_A=0, the regex stand-in runs in its slot).
 */
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const has = p => fs.existsSync(path.join(ROOT, p));

const HAVE_MODEL_B = has('model_b_service/.venv/bin/python');
const modelADir = process.env.MODEL_A_DIR ? path.resolve(process.env.MODEL_A_DIR) : path.join(ROOT, 'model_a_service', 'model_a_v13');
const MODEL_A_OFF = ['0', 'false'].includes(String(process.env.MCS_ENABLE_MODEL_A || '').toLowerCase());
const HAVE_MODEL_A = MODEL_A_OFF
  || (has('model_a_service/.venv/bin/python') && fs.existsSync(path.join(modelADir, 'model.safetensors')));

const missing = [!HAVE_MODEL_B && 'Model B venv', !HAVE_MODEL_A && 'Model A venv or v1.3 weights'].filter(Boolean);
/** false when every required model is installed, else the reason to skip. */
const SKIP_WITHOUT_MODELS = missing.length ? `${missing.join(' and ')} missing (see README.md, Setup)` : false;

module.exports = { HAVE_MODEL_A, HAVE_MODEL_B, SKIP_WITHOUT_MODELS };
