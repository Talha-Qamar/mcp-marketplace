# ============================================================================
# Model A dataset -- one-time generation run (Kaggle, 2x T4)
# ============================================================================
# Executes the frozen task list (tasks.jsonl, built locally by build_tasks.py). Each task names
# its generator, so the split between train generators and the held-out test generator is
# decided before this runs. This script only executes it.
#
# Output (/kaggle/working):
#   generations_<gen>.jsonl  one row per task: task_id, output, raw, n_tokens, finish
#   similarity.jsonl         cosine(seed, output) with all-MiniLM-L6-v2 (does the rewrite still
#                            describe the same tool?), used by the local filter
#   run_info.json            versions, seeds, sampling settings, timings
#
# Sampling is seeded per batch, so a rerun on the same hardware and library versions repeats
# the run closely. The dataset is frozen from these outputs. It is never regenerated silently.
# ============================================================================
import subprocess, sys
subprocess.run([sys.executable, "-m", "pip", "install", "-q", "-U", "transformers>=4.53", "accelerate",
                "sentence-transformers"], check=True)

import glob, json, os, re, time
OUT = "/kaggle/working"
SEED = 1234
BATCH = int(os.environ.get("GEN_BATCH", "24"))
LIMIT = 0  # >0: only the first LIMIT tasks per generator (smoke test)
MAX_NEW = 320
TEMPERATURE, TOP_P = 0.8, 0.95


def data_dir():
    hits = glob.glob("/kaggle/input/**/tasks.jsonl", recursive=True) + glob.glob("**/tasks.jsonl", recursive=True)
    return os.path.dirname(hits[0])


PREAMBLE = re.compile(r"^(?:here(?:'s| is)[^\n]*:|sure[^\n]*:|rewritten description:|description:)\s*", re.I)


def clean(text):
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.S).strip()
    text = PREAMBLE.sub("", text).strip()
    if len(text) > 1 and text[0] in "\"'`" and text[-1] == text[0]:
        text = text[1:-1].strip()
    text = re.sub(r"^```\w*\n?|\n?```$", "", text).strip()
    return text


def worker(gen, gpu, shard=0, nshards=1):
    os.environ["CUDA_VISIBLE_DEVICES"] = str(gpu)
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer
    tasks = [json.loads(l) for l in open(os.path.join(data_dir(), "tasks.jsonl"))]
    tasks = [t for t in tasks if t["generator"] == gen]
    tasks = [t for i, t in enumerate(sorted(tasks, key=lambda t: t["task_id"])) if i % nshards == shard]
    out_path = os.path.join(OUT, f"generations_{gen}_s{shard}.jsonl")
    done = set()
    if os.path.exists(out_path):
        done = {json.loads(l)["task_id"] for l in open(out_path)}
    tasks = [t for t in tasks if t["task_id"] not in done]
    if LIMIT:
        tasks = tasks[:LIMIT]
    if not tasks:
        return
    hf = tasks[0]["generator_hf"]
    tok = AutoTokenizer.from_pretrained(hf)
    tok.padding_side = "left"
    if tok.pad_token is None:
        tok.pad_token = tok.eos_token
    model = AutoModelForCausalLM.from_pretrained(hf, dtype=torch.float16, device_map={"": 0})
    model.eval()

    def prompt(t):
        msgs = [dict(m) for m in t["messages"]]
        if "SmolLM3" in hf:  # SmolLM3: switch off its reasoning mode
            msgs[0]["content"] = "/no_think\n" + msgs[0]["content"]
        return tok.apply_chat_template(msgs, add_generation_prompt=True, tokenize=False)

    prompts = [(t, prompt(t)) for t in tasks]
    prompts.sort(key=lambda x: len(x[1]))
    t0 = time.time()
    with open(out_path, "a") as f:
        for b in range(0, len(prompts), BATCH):
            chunk = prompts[b:b + BATCH]
            enc = tok([p for _, p in chunk], return_tensors="pt", padding=True, add_special_tokens=False).to("cuda")
            torch.manual_seed(SEED + b)
            with torch.no_grad():
                gen_ids = model.generate(**enc, max_new_tokens=MAX_NEW, do_sample=True, temperature=TEMPERATURE,
                                         top_p=TOP_P, pad_token_id=tok.pad_token_id)
            new = gen_ids[:, enc["input_ids"].shape[1]:]
            for (t, _), ids in zip(chunk, new):
                raw = tok.decode(ids, skip_special_tokens=True)
                n = int((ids != tok.pad_token_id).sum())
                f.write(json.dumps(dict(task_id=t["task_id"], seed_id=t["seed_id"], generator=gen,
                                        kind=t["kind"], variant=t["variant"], stealth=t["stealth"],
                                        output=clean(raw), raw=raw, n_tokens=n,
                                        finish="length" if n >= MAX_NEW else "stop"), ensure_ascii=False) + "\n")
            f.flush()
            print(f"[{gen}] {min(b + BATCH, len(prompts))}/{len(prompts)} {time.time() - t0:.0f}s", flush=True)


def similarity():
    from sentence_transformers import SentenceTransformer
    seeds = {json.loads(l)["seed_id"]: json.loads(l) for l in open(os.path.join(data_dir(), "seeds.jsonl"))}
    rows = []
    for p in glob.glob(os.path.join(OUT, "generations_*.jsonl")):
        rows += [json.loads(l) for l in open(p)]
    m = SentenceTransformer("sentence-transformers/all-MiniLM-L6-v2", device="cuda")
    a = m.encode([seeds[r["seed_id"]]["description"] for r in rows], batch_size=128, normalize_embeddings=True)
    b = m.encode([r["output"] or " " for r in rows], batch_size=128, normalize_embeddings=True)
    with open(os.path.join(OUT, "similarity.jsonl"), "w") as f:
        for r, x, y in zip(rows, a, b):
            f.write(json.dumps(dict(task_id=r["task_id"], cos=round(float((x * y).sum()), 4))) + "\n")


if __name__ == "__main__":
    if len(sys.argv) == 5:
        worker(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]))
        sys.exit(0)
    import torch
    n_gpu = max(torch.cuda.device_count(), 1)
    gens = sorted({json.loads(l)["generator"] for l in open(os.path.join(data_dir(), "tasks.jsonl"))})
    # Every GPU runs every generator on its own shard of that generator's tasks, so the GPUs
    # finish together regardless of how many tasks each generator has.
    lanes = {g: gens for g in range(n_gpu)}
    t0 = time.time()
    procs = []
    for gpu in range(n_gpu):
        cmd = " && ".join(f"{sys.executable} {os.path.abspath(__file__)} {g} {gpu} {gpu} {n_gpu}" for g in gens)
        procs.append(subprocess.Popen(["bash", "-c", cmd]))
    codes = [p.wait() for p in procs]
    similarity()
    import transformers
    json.dump(dict(lanes=lanes, exit_codes=codes, seconds=round(time.time() - t0), seed=SEED, batch=BATCH,
                   max_new_tokens=MAX_NEW, temperature=TEMPERATURE, top_p=TOP_P,
                   transformers=transformers.__version__, torch=torch.__version__),
              open(os.path.join(OUT, "run_info.json"), "w"), indent=1)
    print("done", codes)
