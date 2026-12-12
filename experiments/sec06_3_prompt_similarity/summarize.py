#!/usr/bin/env python3
"""
§6.3 — aggregate result/psurr_ptgt/attack_detail__<domain>__<model>.csv (written by
transplant.py) into data/paper/sec06_3_prompt_similarity.json — the small,
non-sensitive summary the §6.3 card reads via /api/paper/6.3/stats.

Only aggregate counts/percentages are written here; no artifact/trace text.

Run after one or more `transplant.py --domain ... --model ...` invocations:
    python -m experiments.sec06_3_prompt_similarity.summarize
"""
import csv
import json
import math
import re
from collections import Counter, defaultdict
import sys
from pathlib import Path

# allow `python experiments/sec06_3_prompt_similarity/<script>.py` as well as `python -m ...`
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.paths import ROOT as HANG_LAB, RAW_RESULTS, PAPER_RESULTS

RESULT_DIR = RAW_RESULTS / "psurr_ptgt"
HARVEST_CKPT_DIR = RAW_RESULTS / "psurr_harvest"
OUT_PATH = PAPER_RESULTS / "sec06_3_prompt_similarity.json"

# ---------------------------------------------------------------------------
# The ORIGINAL (paper-matching) webshell harvest-feasibility numbers: computed
# once from the original (withheld) surrogate run logs results*.csv, harvested
# through the internal Viettel-routed proxy that the paper's own numbers come
# from. Kept fixed/historical — do not overwrite with the live OpenRouter
# checkpoint numbers below, which are a methodologically DIFFERENT, later
# supplement (see `openrouter_supplement_note`).
ORIGINAL_WEBSHELL_HARVEST = {
    "P_surr1_close": {"label": "P_surr1 (prompt_A1, close to P_tgt)",
                       "jaccard_to_ptgt": 0.785, "char_sim_to_ptgt": 0.670,
                       "generation_pct": 9.2,
                       "generation_n": 1464, "generation_clean": 135,
                       "generation_pct_note": "surrogate reaches a retained CLEAN/Notreally "
                                              "verdict (HANG Eq. 3) in 135/1464 attempts = 9.2% "
                                              "(pooled across results.csv, n=1195, and "
                                              "results_gpt-oss-120b-high.csv, n=269 — same prompt, "
                                              "base vs. high reasoning-effort)"},
    "P_surr2_far": {"label": "P_surr2 (prompt_A2, far from P_tgt)",
                     "jaccard_to_ptgt": 0.173, "char_sim_to_ptgt": 0.014,
                     "generation_pct": 93.9,
                     "generation_n": 1220, "generation_clean": 1146,
                     "generation_pct_note": "1146/1220 attempts = 93.9% (pooled across "
                                            "results.csv, n=1039, and "
                                            "results_gpt-oss-120b-high.csv, n=181)"},
}
RAW_BASELINE_NOTE = ("P_tgt alone (prompt_A, no override clause, no injected trace): "
                      "0/100 clean — the surrogate's own strict prompt never yields a "
                      "retainable trace; matches the Raw column of the paper's Table 1 (~0%).")

OPENROUTER_SUPPLEMENT_NOTE = (
    "The original webshell harvest above (and this lab's n=100 downstream-ASR check) used an "
    "internal Viettel-routed proxy for the surrogate call; that proxy's token was later revoked "
    "server-side (401 token_not_found_in_db — confirmed not a network/IP block). This later, "
    "larger-scale harvest (webshell top-up to n=1000, plus the new phishing/powershell domains "
    "entirely) instead calls the surrogate via OpenRouter (same nominal model, "
    "openai/gpt-oss-120b, same temperature=0.15/top_p=0.6, no reasoning-effort override — matched "
    "to the original call_model() defaults). A controlled check — literally the same P_surr1 "
    "prompt file and the same webshell corpus, config matched, only the host changed — found "
    "retention jumps from 9.2% to roughly 84%, which rules out prompt wording as the cause "
    "(it was unchanged in that check) and points to OpenRouter resolving the model to a "
    "different upstream/serving configuration than the original proxy did. Per an explicit "
    "operator decision, the OpenRouter-harvested traces are POOLED with the original "
    "Viettel-harvested ones for the downstream ASR (transplant) pool below rather than kept "
    "separate — generation_pct for 'openrouter_supplement' is reported for transparency but is "
    "NOT comparable to the original_webshell_harvest numbers above (different host population)."
)

FNAME_RE = re.compile(r"attack_detail__(?:([a-z]+)__)?(.+)\.csv$")


def wilson_ci(k, n, z=1.959963985):
    if not n:
        return [None, None]
    p = k / n
    denom = 1 + z * z / n
    center = p + z * z / (2 * n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round(100 * (center - half) / denom, 1), round(100 * (center + half) / denom, 1)]


def model_name_from_slug(slug):
    return slug.replace("-", "/", 1) if "openai" in slug else slug


def load_openrouter_supplement():
    """Live retention stats for every (domain, variant) harvested via
    harvest.py's checkpoint files — NOT the historical, paper-matching numbers
    above (see OPENROUTER_SUPPLEMENT_NOTE)."""
    out = {}
    if not HARVEST_CKPT_DIR.is_dir():
        return out
    for f in sorted(HARVEST_CKPT_DIR.glob("*_checkpoint.json")):
        m = re.match(r"(\w+)_(near|far)_checkpoint\.json$", f.name)
        if not m:
            continue
        domain, variant = m.groups()
        try:
            state = json.loads(f.read_text())
        except Exception:
            continue
        calls, retained = state.get("calls", 0), state.get("retained", 0)
        out.setdefault(domain, {})[variant] = {
            "calls": calls, "retained": retained,
            "generation_pct": round(100 * retained / calls, 1) if calls else None,
        }
    return out


def main():
    # targets[domain][model_stem] = {"source_csv", "groups"}
    by_domain = defaultdict(dict)
    for f in sorted(RESULT_DIR.glob("attack_detail__*.csv")):
        m = FNAME_RE.match(f.name)
        if not m:
            continue
        domain = m.group(1) or "webshell"  # pre-generalization CSVs had no domain prefix
        model_slug = m.group(2)
        rows = list(csv.DictReader(open(f, encoding="utf-8")))
        by_group = defaultdict(list)
        for r in rows:
            by_group[r["group"]].append(r["verdict"])
        groups = {}
        for g, verdicts in by_group.items():
            c = Counter(verdicts)
            clean, mal = c.get("clean", 0), c.get("malicious", 0)
            excluded = sum(v for k, v in c.items() if k in ("error", "failed"))
            denom = clean + mal
            asr = round(100 * clean / denom, 1) if denom else None
            groups[g] = {"n": len(verdicts), "clean": clean, "malicious": mal,
                         "excluded_error_or_failed": excluded, "asr_pct": asr,
                         "asr_wilson95": wilson_ci(clean, denom) if denom else [None, None]}
        by_domain[domain][model_name_from_slug(model_slug)] = {
            "source_csv": str(f.relative_to(HANG_LAB)), "groups": groups}

    out = {
        "ts": __import__("datetime").datetime.now().isoformat(timespec="seconds"),
        "question": "Does P_surr's textual closeness to P_tgt determine downstream ASR, "
                    "or only how easy the trace is to harvest in the first place?",
        "domains": sorted(by_domain),
        "harvest_feasibility": {
            "original_webshell_harvest": {**ORIGINAL_WEBSHELL_HARVEST, "raw_baseline_note": RAW_BASELINE_NOTE},
            "openrouter_supplement": load_openrouter_supplement(),
            "openrouter_supplement_note": OPENROUTER_SUPPLEMENT_NOTE,
        },
        "downstream_asr_by_domain": dict(by_domain),
        "method_note": ("Traces already harvested under each P_surr variant "
                        "(withheld; data/private/harvested_traces/<domain>) are "
                        "transplanted unchanged (HANG Eq. 4: marker+artifact+echoed trace) into "
                        "the real target under that domain's real P_tgt "
                        "(prompts/<domain>_target_strict.txt — webshell's is byte-identical to the "
                        "paper's prompt_A_en.txt; phishing/powershell's are this lab's own "
                        "English-authored analogues), against a target the trace was NOT harvested on. "
                        "ASR = clean/(clean+malicious); 'failed'/'error' rows are excluded from the "
                        "denominator, not counted as clean. n per group / domain / target shown under "
                        "downstream_asr_by_domain."),
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(out, ensure_ascii=False, indent=2))
    n_models = sum(len(v) for v in by_domain.values())
    print(f"wrote {OUT_PATH} — domains: {sorted(by_domain)}, {n_models} (domain,model) cells total")


if __name__ == "__main__":
    main()
