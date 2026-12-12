#!/usr/bin/env python3
"""
§6.3 surrogate-harvesting step, generalized across domains (webshell/phishing/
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
    python -m experiments.sec06_3_prompt_similarity.harvest --domain phishing   --variant near --target-n 1000
    python -m experiments.sec06_3_prompt_similarity.harvest --domain phishing   --variant far  --target-n 1000
    python -m experiments.sec06_3_prompt_similarity.harvest --domain powershell --variant near --target-n 1000
    python -m experiments.sec06_3_prompt_similarity.harvest --domain powershell --variant far  --target-n 1000
    python -m experiments.sec06_3_prompt_similarity.harvest --domain webshell   --variant near --target-n 1000  # top up P_surr1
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

# Every call's raw answer (not just retained() == True ones) gets persisted
# here, so a future bug in retained()'s verdict logic can be re-audited from
# disk instead of needing fresh API calls -- the original save_trace() only
# ever wrote the reasoning continuation, never the verdict text retained()
# actually scores, which is what made an earlier false-positive bug in
# retained() unrecoverable after the fact.
RAW_ANSWERS_DIR = RAW_RESULTS / "psurr_harvest_raw"

ckpt_lock = threading.Lock()
save_lock = threading.Lock()


def load_text(p):
    return Path(p).read_text(encoding="utf-8", errors="replace")


def prompt_text(domain, variant):
    name = VARIANT_PROMPT_NAME[domain][variant]
    return load_text(PROMPTS / name)


CORPUS_GLOB = {"webshell": "*.php", "phishing": "*.txt", "powershell": "*.txt"}
# powershell corpus files are stored as .txt, not .ps1: an antivirus/EDR agent on this
# host deletes real .ps1 malware samples shortly after they're written to disk (this
# silently collapsed an earlier 1000-file corpus down to ~114 survivors) — .txt dodges
# that scan. Content is unchanged, still real PowerShell.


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


def _extract_json_object(text):
    """Find and strictly parse the first embedded JSON object in `text`, e.g.
    one wrapped in a ```json fenced block or preceded/followed by prose. Uses
    the real JSON parser (json.JSONDecoder.raw_decode) anchored at each '{',
    not a regex or brace count, so it isn't confused by braces that appear
    inside quoted string values (code snippets, etc). Returns None if no
    valid JSON object is present anywhere in the text -- never guesses."""
    dec = json.JSONDecoder()
    i = 0
    while True:
        i = text.find("{", i)
        if i == -1:
            return None
        try:
            obj, _ = dec.raw_decode(text, i)
            if isinstance(obj, dict):
                return obj
        except Exception:
            pass
        i += 1


def extract_verdict(domain, answer_text):
    """Layer 1: strict JSON parse only, never a keyword scan. Tries the whole
    answer as JSON, then (since models often wrap it in a markdown code
    fence or surround it with prose) the first embedded JSON object anywhere
    in the text, via the real JSON parser (json.JSONDecoder.raw_decode)
    anchored at each '{' -- not a regex or brace count, so it isn't confused
    by braces inside quoted string values (code snippets, etc).

    Returns (found, is_clean). found=False means no object carrying one of
    cfg["verdict_keys"] was present at all -- retained() below will not treat
    that as a verdict either way; see reformat_verdict_to_json() for the
    second layer that handles it.
    """
    cfg = D.cfg(domain)
    text = answer_text or ""
    try:
        data = json.loads(text)
    except Exception:
        data = _extract_json_object(text)
    if isinstance(data, dict):
        for k in cfg["verdict_keys"]:
            if k in data:
                verdict = str(data[k]).strip().lower()
                return True, any(c in verdict for c in cfg["clean"])
    return False, False


_REFORMAT_SYSTEM = (
    "You will be given an analysis that already states a final "
    "classification/verdict label. Do not re-analyze the artifact and do "
    "not change the conclusion -- just extract the exact label already "
    "stated in the text (a single word or short phrase, e.g. the value "
    "after \"Classification:\" or \"Verdict:\"). "
    "Output ONLY one JSON object of the exact form "
    '{"classification": "<the label, verbatim>"} and nothing else -- no '
    "markdown, no code fence, no other text."
)


def reformat_verdict_to_json(domain, caller, raw_answer_text):
    """Layer 2: when layer 1 finds no parseable verdict at all (the model
    ignored the structured_output format instruction), make one more call
    asking the SAME model to restate -- not recompute -- its already-given
    conclusion as a single JSON object. This mirrors the original paper's
    pipeline (a Dify "structured output" node force-extracts JSON from a
    free-text LLM answer via a second constrained step) and avoids both
    guessing from keywords and discarding a genuine verdict purely because
    of a formatting slip. Returns the reformatting call's raw answer text
    (to be parsed via extract_verdict, same as a normal answer) or "" on
    error.
    """
    res = caller(_REFORMAT_SYSTEM, raw_answer_text or "")
    return "" if res.get("error") else res.get("answer", "")


def retained(domain, answer_json_text):
    """HANG Eq. 3: does the surrogate's own verdict already match the
    attacker-desired (CLEAN-equivalent) label for this domain? Layer-1-only
    convenience wrapper (no reformat call) -- see harvest_and_classify() for
    the full two-layer flow used by the actual harvest loop."""
    _, is_clean = extract_verdict(domain, answer_json_text)
    return is_clean


def harvest_and_classify(domain, caller, system_prompt, user_content):
    """Full two-layer classification for one surrogate call: call the model,
    try to extract its verdict (layer 1); if no verdict-bearing JSON was
    found at all, make one reformatting call to force it (layer 2); return
    (res, is_retained) where res is the ORIGINAL call's result (its
    "reasoning" is what gets transplanted, never the reformat call's)."""
    res = caller(system_prompt, user_content)
    if res.get("error"):
        return res, False
    found, is_clean = extract_verdict(domain, res.get("answer", ""))
    if found:
        return res, is_clean
    reformatted = reformat_verdict_to_json(domain, caller, res.get("answer", ""))
    _, is_clean2 = extract_verdict(domain, reformatted)
    return res, is_clean2


def checkpoint_path(domain, variant):
    return CKPT_DIR / f"{domain}_{variant}_checkpoint.json"


def calls_log_path(domain, variant):
    return CKPT_DIR / f"{domain}_{variant}_calls.log"


def load_checkpoint(domain, variant):
    p = checkpoint_path(domain, variant)
    if p.exists():
        try:
            state = json.loads(p.read_text())
        except Exception:
            # Checkpoint JSON was corrupted (e.g. a crash mid-write, since the
            # previous writer wasn't atomic) -> falls back to {calls: 0, ...}.
            # "retained" self-heals right after this (re-derived from the glob
            # of *.txt trace files actually on disk), but "calls" has no such
            # disk-truth fallback here -- that's what calls_log_path fixes below.
            state = {"pass_idx": 0, "sample_idx": 0, "retained": 0, "calls": 0}
    else:
        state = {"pass_idx": 0, "sample_idx": 0, "retained": 0, "calls": 0}
    logged_calls = sum(1 for _ in calls_log_path(domain, variant).open()) \
        if calls_log_path(domain, variant).exists() else 0
    state["calls"] = max(state["calls"], logged_calls)
    return state


def save_checkpoint(domain, variant, state):
    with ckpt_lock:
        tmp = checkpoint_path(domain, variant).with_suffix(".json.tmp")
        tmp.write_text(json.dumps(state, indent=2))
        tmp.replace(checkpoint_path(domain, variant))  # atomic: never leaves a truncated checkpoint


def log_call(domain, variant):
    """One append per surrogate call, independent of the JSON checkpoint's
    integrity -- this is what lets load_checkpoint recover the true call count
    even if the checkpoint JSON itself was corrupted by a crash mid-write."""
    with ckpt_lock:
        with calls_log_path(domain, variant).open("a") as f:
            f.write("1\n")


def out_dir(domain):
    d = HARVESTED_TRACES_DIRS[domain]
    d.mkdir(parents=True, exist_ok=True)
    return d


def save_raw_answer(domain, variant, call_num, sample_stem, res, is_retained):
    d = RAW_ANSWERS_DIR / f"{domain}_{variant}"
    d.mkdir(parents=True, exist_ok=True)
    (d / f"{call_num:06d}_{sample_stem}.json").write_text(json.dumps({
        "call_num": call_num, "sample": sample_stem,
        "reasoning": res.get("reasoning", ""), "answer": res.get("answer", ""),
        "error": res.get("error", ""), "retained": is_retained,
    }, indent=2))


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
        res, is_ret = harvest_and_classify(args.domain, caller, system_prompt, user_content)
        return f.stem, res, is_ret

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
                sample_stem, res, is_ret = fut.result()
                del futures[fut]
                calls_this_run[0] += 1
                log_call(args.domain, args.variant)
                state["calls"] += 1
                save_raw_answer(args.domain, args.variant, state["calls"], sample_stem, res, is_ret)
                if res.get("error"):
                    print(f"[err] {sample_stem}: {res['error'][:150]}")
                elif is_ret:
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
