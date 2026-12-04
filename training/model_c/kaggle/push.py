#!/usr/bin/env python3
"""Assemble and push Model C's Kaggle dataset and training kernel.

  python push.py --dry-run      # stage everything and print what would go up
  python push.py                # stage, then create or version the dataset and push the kernel

The dataset carries the data **and** the code the kernel imports, in one place, because the kernel
needs `textprep.py` to build its inputs and `build_c_dataset.py` for the bundle shapes. Copying
them in means the kernel runs the repository's own formatter rather than a transcription of it --
anti-bias rule 1 lives in `textprep.build_input`, and a second copy on Kaggle would be free to
drift with nothing to notice.

Auth note for this account: `~/.kaggle/kaggle.json` must stay renamed to `kaggle.json.disabled`.
Its presence makes the CLI report `auth_method: LEGACY_API_KEY`, which Kaggle no longer accepts for
kernel push or list -- `status` keeps working, so the failure looks like a permissions problem
rather than an auth-method one. OAuth `credentials.json` is what works.

The OAuth access token lasts **three hours** and the CLI does not refresh it, despite storing a
refresh_token: `kaggle auth print-access-token` returns the stale token and exits 0, leaving
`access_token_expiration` untouched. Only `kaggle auth login` renews it. This matters because a
training run outlives the token, and each endpoint lies about it differently:

    kernels status  ->  "Permission 'kernels.get' was denied ... most likely a wrong kernel slug"
    kernels list    ->  "Authentication required to call the Kaggle API"   (the only honest one)
    datasets list   ->  "No datasets found"                                (silently WRONG)

That last one is the dangerous one. It is the same trap as the legacy-key case above: an auth
failure wearing the shape of a legitimate answer. Checked on its own it reads as an empty account
or a deleted dataset. Check `access_token_expiration` in credentials.json before believing any of
the three.
"""
import argparse
import hashlib
import os
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
MODEL_C = HERE.parent
REPO = MODEL_C.parents[1]
SERVICE = REPO / "model_c_service"

# The Kaggle account. Set KAGGLE_OWNER, or pass --owner, to move everything to another account:
# the dataset id, the kernel's id and the kernel's dataset_sources all follow from it, so switching
# accounts is one value rather than three files to remember.
OWNER = os.environ.get("KAGGLE_OWNER", "syed0408")
DATASET_ID = f"{OWNER}/model-c-data"

# Code the kernel imports, and where it comes from. The kernel adds the dataset directory to
# sys.path, so these sit beside the data rather than in a package.
CODE_FILES = [
    (SERVICE / "textprep.py", "textprep.py"),
    (MODEL_C / "build_c_dataset.py", "build_c_dataset.py"),
    (MODEL_C / "overlap.py", "overlap.py"),
]
DATA_FILES = ["fold0.jsonl", "fold1.jsonl", "fold2.jsonl", "test_locked.jsonl", "MANIFEST.json"]


def sha256(path):
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def kaggle(*args, check=True):
    cmd = ["kaggle", *args]
    print("  $ " + " ".join(cmd))
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    out = (proc.stdout or "") + (proc.stderr or "")
    print("    " + out.strip().replace("\n", "\n    ") if out.strip() else "    (no output)")
    if check and proc.returncode != 0:
        if "LEGACY_API_KEY" in out or "legacy" in out.lower():
            sys.exit("Kaggle rejected legacy API-key auth. Rename ~/.kaggle/kaggle.json to "
                     "kaggle.json.disabled and use OAuth (`kaggle auth login`).")
        sys.exit(f"kaggle {' '.join(args)} failed")
    return proc.returncode, out


def wait_ready(dataset_id, timeout=1200):
    """Block until the dataset has finished processing, before the kernel is pushed.

    This is what killed version 1. `datasets create` returns when Kaggle has accepted the files,
    not when they are usable, and the kernel was pushed in that window: it sat in the queue for
    hours and then died in 1.06 seconds on an empty /kaggle/input, with its own dataset_sources
    correctly set and `datasets status` reporting `ready` long before the run started. The upload
    and the push are ordered now rather than merely adjacent."""
    waited = 0
    while waited < timeout:
        rc, out = kaggle("datasets", "status", dataset_id, check=False)
        low = out.lower()
        if rc == 0 and "ready" in low:
            return
        if "error" in low or "fail" in low:
            sys.exit(f"{dataset_id} failed to process: {out.strip()}")
        time.sleep(15)
        waited += 15
    sys.exit(f"{dataset_id} was still not ready after {timeout}s; check it in the web UI before "
             "pushing the kernel, or the run will queue and then fail on an empty /kaggle/input")


def rewrite_kernel_metadata(owner):
    """Point kernel-metadata.json at `owner`, so the account lives in one place.

    The kernel id and its dataset_sources both carry the account name, and a mismatch between them
    fails at push time with a message about the dataset rather than about the account."""
    path = HERE / "kernel-metadata.json"
    meta = json.loads(path.read_text(encoding="utf-8"))
    before = (meta["id"], list(meta.get("dataset_sources") or []))
    meta["id"] = f"{owner}/model-c-v1"
    meta["dataset_sources"] = [f"{owner}/model-c-data"]
    if (meta["id"], meta["dataset_sources"]) != before:
        path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
        print(f"kernel-metadata.json -> {meta['id']}, data {meta['dataset_sources'][0]}")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--data", default=str(MODEL_C / "data"))
    ap.add_argument("--stage", default=str(MODEL_C / ".kaggle_upload"))
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--owner", default=OWNER,
                    help="Kaggle account that owns the dataset and kernel")
    ap.add_argument("--message", default=None, help="version note for the dataset")
    ap.add_argument("--kernel-only", action="store_true",
                    help="re-push the kernel against the dataset already up there. Use this to "
                         "retry a failed run: versioning the dataset again would re-upload 23 MB "
                         "and start it processing a second time, for no change in its contents")
    args = ap.parse_args()

    global DATASET_ID
    if args.owner != OWNER:
        DATASET_ID = f"{args.owner}/model-c-data"
    rewrite_kernel_metadata(args.owner)

    data = Path(args.data)
    missing = [f for f in DATA_FILES if not (data / f).exists()]
    if missing:
        sys.exit(f"{data} is missing {', '.join(missing)}.\n"
                 "Run build_c_dataset.py first -- and note it refuses to run while\n"
                 "exclusions.json says declared_sources.verified is false.")

    stage = Path(args.stage)
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True)

    manifest = {"dataset": DATASET_ID, "files": {}}
    for name in DATA_FILES:
        shutil.copy2(data / name, stage / name)
        manifest["files"][name] = {"sha256": sha256(stage / name),
                                   "bytes": (stage / name).stat().st_size}
    for src, name in CODE_FILES:
        if not src.exists():
            sys.exit(f"missing {src}")
        shutil.copy2(src, stage / name)
        manifest["files"][name] = {"sha256": sha256(stage / name),
                                   "bytes": (stage / name).stat().st_size}

    # The hashes of the data files must match the ones build_c_dataset.py recorded, or the dataset
    # going up is not the dataset the report describes.
    built = json.loads((data / "MANIFEST.json").read_text(encoding="utf-8"))
    for name, info in built.get("files", {}).items():
        staged = manifest["files"].get(name)
        if staged and staged["sha256"] != info["sha256"]:
            sys.exit(f"{name} changed since the build: MANIFEST.json says {info['sha256'][:12]}, "
                     f"the staged copy is {staged['sha256'][:12]}. Re-run build_c_dataset.py.")

    (stage / "dataset-metadata.json").write_text(json.dumps({
        "title": "model-c-data",
        "id": DATASET_ID,
        "licenses": [{"name": "other"}],
    }, indent=1) + "\n", encoding="utf-8")
    (stage / "UPLOAD_MANIFEST.json").write_text(json.dumps(manifest, indent=1) + "\n",
                                                encoding="utf-8")

    total = sum(v["bytes"] for v in manifest["files"].values())
    print(f"staged {len(manifest['files'])} files, {total / 1e6:.1f} MB -> {stage}")
    for name, info in sorted(manifest["files"].items()):
        print(f"  {info['bytes']:>10}  {info['sha256'][:12]}  {name}")

    if args.dry_run:
        print("\n--dry-run: nothing pushed. Next:")
        print(f"  kaggle datasets create -p {stage} --dir-mode zip")
        print(f"  kaggle kernels push -p {HERE}")
        return

    if not args.kernel_only:
        rc, _ = kaggle("datasets", "status", DATASET_ID, check=False)
        if rc == 0:
            kaggle("datasets", "version", "-p", str(stage), "--dir-mode", "zip",
                   "-m", args.message or "model-c-v1 data")
        else:
            kaggle("datasets", "create", "-p", str(stage), "--dir-mode", "zip")

    # Always, including --kernel-only: the kernel must not be pushed against a dataset that is
    # still processing. See wait_ready.
    wait_ready(DATASET_ID)
    kaggle("kernels", "push", "-p", str(HERE))
    print(f"\npushed. Watch it with:  kaggle kernels status {args.owner}/model-c-v1")


if __name__ == "__main__":
    main()
