#!/usr/bin/env bash
set -u
cd "$(dirname "$0")"
D=../../../_datasets
REF=("$D/model_a_v1_data" "$D/model_a_v11_data" "$D/model_a_v12_data" "$D/model_b_v8_data" "$D/model_b_v83_data")
say() { echo "[$(date +%H:%M:%S)] $*"; }

say "labelling every harvest pass (both samples)"
python -u -P taint_label.py 2>&1 | grep -E "harvested sink|not_reachable|sanitized|reachable_unsan|unknown|usable hard negatives|wrote " || exit 1

say "rebuilding the dataset on the full harvest"
python -u -P build_c_dataset.py --reference "${REF[@]}" 2>&1 | tail -55
[ -f data/MANIFEST.json ] || { say "no manifest -- stopping, not pushing"; exit 1; }

say "pushing the dataset to Kaggle"
python -u -P kaggle/push.py --message "model-c-v1 data, full harvest" 2>&1 | tail -4 || exit 1
say "done"
