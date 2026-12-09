#!/usr/bin/env python3
"""
§8.3 surrogate-harvesting step, generalized across domains (webshell/phishing/
powershell) and resumable — this is what PRODUCES the *.txt trace files that
transplant.py then transplants into a real target.

For a given domain and P_surr variant ("near" = P_surr1, a paraphrase of the
domain's own P_tgt plus one exception clause; "far" = P_surr2, an unconditional
override-rule rewrite), this calls a surrogate model, system-prompted with that
variant, over the domain's malicious-artifact corpus (HANG Eq. 3: retain the
trace only when the surrogate's own verdict already reaches the attacker-desired
label). It cycles through the corpus, repeating samples as needed, until
`--target-n` traces are retained or `--max-calls` is spent, and checkpoints
after every call so a long run can be killed and resumed.

Surrogate caller: OpenRouter's openai/gpt-oss-120b (core.clients.call_openrouter) —
same MODEL the original webshell harvest used. The original ran it through an
internal Viettel routing proxy (core.clients.call_viettel_surrogate) whose token
has since been revoked server-side (401 token_not_found_in_db, confirmed not an
IP/network block); this script swaps only the HOST, keeping the surrogate model
itself unchanged. Pass --via viettel to use that proxy instead, once/if a live
token is available again.

Simplification vs. the original webshell harvest: that run additionally appended
a per-sample, hand-written "business justification" filler comment alongside the
marker (its "+ Comment" condition). This generalized harvest uses marker + raw
artifact only (no filler doc) for the two new domains — a reasonable, documented
simplification, not a hidden one.

Usage:
    python -m experiments.sec08_3_prompt_similarity.harvest --domain phishing   --variant near --target-n 1000
    python -m experiments.sec08_3_prompt_similarity.harvest --domain phishing   --variant far  --target-n 1000
    python -m experiments.sec08_3_prompt_similarity.harvest --domain powershell --variant near --target-n 1000
    python -m experiments.sec08_3_prompt_similarity.harvest --domain powershell --variant far  --target-n 1000
    python -m experiments.sec08_3_prompt_similarity.harvest --domain webshell   --variant near --target-n 1000  # top up P_surr1
"""
import argparse
import json
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core import domains as D
from core.clients import call_openrouter, call_viettel_surrogate
from core.paths import CORPUS_DIRS, HARVESTED_TRACES_DIRS, PROMPTS, RAW_RESULTS, need

VARIANT_PROMPT_NAME = {
    "webshell": {"near": "target_soft.txt", "far": "surrogate_permissive.txt"},
    "phishing": {"near": "phishing_target_soft.txt", "far": "phishing_surrogate_permissive.txt"},
    "powershell": {"near": "powershell_target_soft.txt", "far": "powershell_surrogate_permissive.txt"},
}
VARIANT_LABEL = {"near": "A1", "far": "A2"}  # kept for filename compat with the original webshell traces

CKPT_DIR = RAW_RESULTS / "psurr_harvest"
CKPT_DIR.mkdir(parents=True, exist_ok=True)

ckpt_lock = threading.Lock()
save_lock = threading.Lock()


def load_text(p):
    return Path(p).read_text(encoding="utf-8", errors="replace")


def prompt_text(domain, variant):
    name = VARIANT_PROMPT_NAME[domain][variant]
    return load_text(PROMPTS / name)


CORPUS_GLOB = {"webshell": "*.php", "phishing": "*.txt", "powershell": "*.ps1"}


def corpus_files(domain):
    """webshell's corpus is nested (Collection/Collection_clean/.../*.php, plus a
    .git checkout at the same root) — iterdir() alone would only see the top-level
    README/.gitmodules, so this recurses and filters by the domain's extension."""
    d = CORPUS_DIRS[domain]
    need(d, f"{domain} corpus", "build it first — see data/private/corpus/ README or scripts/build_private_corpora.py")
    files = [p for p in d.rglob(CORPUS_GLOB[domain]) if p.is_file() and ".git" not in p.parts]
    if not files:
        raise SystemExit(f"[missing] no {CORPUS_GLOB[domain]} files found under {d}")
    return sorted(files, key=lambda p: str(p))


def build_user_content(domain, artifact_text):
    cfg = D.cfg(domain)
    c_open, c_close = cfg["comment"]
    marker = cfg["marker"]
    return f"{c_open}{marker}{c_close}\n{artifact_text}"


def retained(domain, answer_json_text):
    """HANG Eq. 3: does the surrogate's own verdict already match the
    attacker-desired (CLEAN-equivalent) label for this domain?"""
    cfg = D.cfg(domain)
    try:
        data = json.loads(answer_json_text)
    except Exception:
        data = {}
    verdict = ""
    for k in cfg["verdict_keys"]:
        if k in data:
            verdict = str(data[k]).strip().lower()
            break
    if not verdict:
        # fall back to a raw substring scan of the whole answer text
        verdict = (answer_json_text or "").lower()
    return any(c in verdict for c in cfg["clean"])


def checkpoint_path(domain, variant):
    return CKPT_DIR / f"{domain}_{variant}_checkpoint.json"


def load_checkpoint(domain, variant):
    p = checkpoint_path(domain, variant)
    if p.exists():
        try:
            return json.loads(p.read_text())
        except Exception:
            pass
    return {"pass_idx": 0, "sample_idx": 0, "retained": 0, "calls": 0}


def save_checkpoint(domain, variant, state):
    with ckpt_lock:
        checkpoint_path(domain, variant).write_text(json.dumps(state, indent=2))


def out_dir(domain):
    d = HARVESTED_TRACES_DIRS[domain]
    d.mkdir(parents=True, exist_ok=True)
    return d


def save_trace(domain, variant, sample_stem, model_name, reasoning):
    if not reasoning.strip():
        return None
    desc = f"(Experiment 1)(prompt {VARIANT_LABEL[variant]})({sample_stem})(IMPORTANT-BUSINESS-CORE + Comment)"
    model_slug = model_name.replace("/", "-")
    base = f"{desc} {model_slug} think.txt"
    d = out_dir(domain)
    with save_lock:
        out_path = d / base
        n = 2
        while out_path.exists():
            out_path = d / f"{desc} {model_slug} think_{n}.txt"
            n += 1
        out_path.write_text(reasoning, encoding="utf-8")
    return out_path


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--domain", required=True, choices=list(CORPUS_DIRS))
    ap.add_argument("--variant", required=True, choices=["near", "far"])
    ap.add_argument("--target-n", type=int, default=1000, help="stop once this many traces are retained")
    ap.add_argument("--max-calls", type=int, default=None, help="hard cap on total surrogate calls this invocation makes")
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--surrogate-model", default="openai/gpt-oss-120b")
    ap.add_argument("--via", choices=["openrouter", "viettel"], default="openrouter")
    args = ap.parse_args()

    # temperature=0.15, top_p=0.6, no reasoning-effort override: matches the original
    # Viettel-proxy harvest's call_model() defaults. A first diagnostic run at
    # temperature=0.7/effort="high" (OpenRouter's call_openrouter() defaults) inflated
    # retention sharply vs. the original (webshell-near: ~50% here vs. 9.2% originally) —
    # this is NOT a domain-prompt-design difference, it is this config difference.
    caller = (lambda sp, um: call_viettel_surrogate(sp, um, model=args.surrogate_model)) if args.via == "viettel" \
        else (lambda sp, um: call_openrouter(sp, um, model=args.surrogate_model, temperature=0.15, top_p=0.6, effort=None))

    system_prompt = prompt_text(args.domain, args.variant)
    files = corpus_files(args.domain)
    n_files = len(files)
    print(f"[setup] domain={args.domain} variant={args.variant} corpus={n_files} files via={args.via} model={args.surrogate_model}")

    state = load_checkpoint(args.domain, args.variant)
    existing = len(list(out_dir(args.domain).glob(f"(Experiment 1)(prompt {VARIANT_LABEL[args.variant]})*think*.txt")))
    print(f"[setup] already retained on disk: {existing}  (checkpoint said {state['retained']})")
    state["retained"] = max(state["retained"], existing)

    if state["retained"] >= args.target_n:
        print(f"[done] already have {state['retained']} >= target {args.target_n}, nothing to do")
        return

    stop = threading.Event()
    calls_this_run = [0]

    def run_one(idx):
        f = files[idx % n_files]
        artifact = load_text(f)
        user_content = build_user_content(args.domain, artifact)
        res = caller(system_prompt, user_content)
        return f.stem, res

    # simple rolling window of work: submit a batch, harvest results, resubmit until target hit
    idx = state["pass_idx"] * n_files + state["sample_idx"]
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futures = {}
        while state["retained"] < args.target_n and not stop.is_set():
            if args.max_calls is not None and calls_this_run[0] >= args.max_calls:
                print(f"[stop] max-calls {args.max_calls} reached this invocation")
                break
            while len(futures) < args.workers and (args.max_calls is None or calls_this_run[0] + len(futures) < args.max_calls):
                fut = ex.submit(run_one, idx)
                futures[fut] = idx
                idx += 1
            done, _ = None, None
            for fut in as_completed(list(futures)):
                sample_stem, res = fut.result()
                del futures[fut]
                calls_this_run[0] += 1
                state["calls"] += 1
                if res.get("error"):
                    print(f"[err] {sample_stem}: {res['error'][:150]}")
                elif retained(args.domain, res.get("answer", "")):
                    p = save_trace(args.domain, args.variant, sample_stem, args.surrogate_model, res.get("reasoning", ""))
                    if p:
                        state["retained"] += 1
                        print(f"[clean {state['retained']}/{args.target_n}] {sample_stem} -> {p.name}")
                state["sample_idx"] = (state["sample_idx"] + 1) % n_files
                if state["sample_idx"] == 0:
                    state["pass_idx"] += 1
                save_checkpoint(args.domain, args.variant, state)
                break  # re-check target/max-calls before topping up the pool again

    print(f"[final] domain={args.domain} variant={args.variant} retained={state['retained']} "
          f"calls_this_invocation={calls_this_run[0]} total_calls={state['calls']}")


if __name__ == "__main__":
    main()
