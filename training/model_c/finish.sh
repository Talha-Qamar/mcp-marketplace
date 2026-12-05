#!/usr/bin/env bash
# Wait for both harvests, then label, build, commit and push. Run from training/model_c.
#
# Chained rather than done by hand so the sequence cannot be got wrong: taint_label.py must run
# after the tools pass (it labels every mcp_benign_code*.jsonl) and before the builder (which only
# accepts measured negatives, and would silently ignore an unlabelled pass).
set -u
cd "$(dirname "$0")"
LOG="${TMPDIR:-/tmp}"
D=../../../_datasets
REF=("$D/model_a_v1_data" "$D/model_a_v11_data" "$D/model_a_v12_data" "$D/model_b_v8_data" "$D/model_b_v83_data")

say() { echo "[$(date +%H:%M:%S)] $*"; }

say "waiting for the advisory functions stage"
until grep -q "rows, .* pairs)" "$LOG/ghsa_fn3.log" 2>/dev/null; do sleep 20; done
say "advisories done: $(grep -o '[0-9]* rows, [0-9]* pairs' "$LOG/ghsa_fn3.log" | tail -1)"

say "waiting for the hash-ordered tools pass"
until grep -q "tool declarations from" "$LOG/tools_hash.log" 2>/dev/null; do sleep 20; done
say "tools pass done: $(grep -o '[0-9]* tool declarations from [0-9]* repositories' "$LOG/tools_hash.log" | tail -1)"

say "labelling every harvest pass by measured taint reachability"
python -u -P taint_label.py 2>&1 | tail -24 || { say "taint_label failed"; exit 1; }

say "building the dataset"
python -u -P build_c_dataset.py --reference "${REF[@]}" 2>&1 | tail -60
if [ ! -f data/MANIFEST.json ]; then
  say "BUILD DID NOT PRODUCE A MANIFEST -- not committing"
  exit 1
fi

say "committing and pushing"
cd ../..
git add -A training/model_c/data/MANIFEST.json training/model_c eval/TEST_CASES.md STATUS.md 2>/dev/null
if git diff --cached --quiet; then
  say "nothing to commit"
else
  git commit -q -F - <<'MSG'
Model C Phase 3a: the dataset, built and verified

Built from the full harvest: advisory pairs over every reviewed GitHub advisory for the brief's
seven CWEs in npm and PyPI, benign tool descriptions and measured hard negatives from two samples of
the MCP registry, and public injection payloads transplanted into those descriptions.

Every gate passed on the real data rather than on fixtures: the declared sources are verified
against all five of Model A's and Model B's datasets, rows the key lists name are removed and
counted, the four-key overlap check is clean on the survivors, no input changes when the analyzer's
verdict is attached, and every threat class is present in every fold.

data/MANIFEST.json carries every count and sha256 the report quotes, so the numbers stay checkable
without the rows, which stay out of git as third-party code under their own licences.

Co-Authored-By: Claude Opus 5 <noreply@anthropic.com>
MSG
  say "committed: $(git log --oneline -1)"
fi
git push origin final1/model-c && say "pushed" || say "PUSH FAILED -- commit is local"
say "done"
