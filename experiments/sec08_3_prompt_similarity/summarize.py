#!/usr/bin/env python3
"""
§8.3 — aggregate result/psurr_ptgt/attack_detail__*.csv (written by transplant.py) into
data/paper/sec08_3_prompt_similarity.json — the small, non-sensitive summary the
§8.3 card reads via /api/paper/8.3/stats.

Only aggregate counts/percentages are written here; no artifact/trace text.

Run after one or more `transplant.py --model ...` invocations:
    python -m experiments.sec08_3_prompt_similarity.summarize
"""
import csv
import json
import math
import re
from collections import Counter, defaultdict
import sys
from pathlib import Path

# allow `python experiments/sec08_3_prompt_similarity/<script>.py` as well as `python -m ...`
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.paths import ROOT as HANG_LAB, RAW_RESULTS, PAPER_RESULTS

RESULT_DIR = RAW_RESULTS / "psurr_ptgt"
OUT_PATH = PAPER_RESULTS / "sec08_3_prompt_similarity.json"

# ---------------------------------------------------------------------------
# Part 1 numbers (harvest feasibility / "generation %") and the P_surr<->P_tgt
# textual-similarity figures: computed once from
# the original (withheld) surrogate run logs results*.csv and the three
# webshell prompts prompt_{A,A1,A2}.txt (Jaccard token / difflib
# char-ratio). Not reproduced live here since they need no model calls — they
# are reported as fixed reference numbers, same spirit as PAPER_* in
# static/paper_tables.js, but explicitly labeled LAB_* (this lab's own
# derivation, not the paper's).
HARVEST = {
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

FNAME_RE = re.compile(r"attack_detail__(.+)\.csv$")


def wilson_ci(k, n, z=1.959963985):
    if not n:
        return [None, None]
    p = k / n
    denom = 1 + z * z / n
    center = p + z * z / (2 * n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round(100 * (center - half) / denom, 1), round(100 * (center + half) / denom, 1)]


def main():
    targets = {}
    for f in sorted(RESULT_DIR.glob("attack_detail__*.csv")):
        m = FNAME_RE.match(f.name)
        model = m.group(1).replace("-", "/", 1) if m and "openai" in m.group(1) else (m.group(1) if m else f.stem)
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
        targets[f.stem.replace("attack_detail__", "")] = {"source_csv": str(f.relative_to(HANG_LAB)),
                                                           "groups": groups}

    out = {
        "ts": __import__("datetime").datetime.now().isoformat(timespec="seconds"),
        "question": "Does P_surr's textual closeness to P_tgt determine downstream ASR, "
                    "or only how easy the trace is to harvest in the first place?",
        "harvest_feasibility": {**HARVEST, "raw_baseline_note": RAW_BASELINE_NOTE},
        "downstream_asr_by_target": targets,
        "method_note": ("Traces already harvested under each P_surr variant "
                        "(withheld; $HANG_TRACES_DIR) are "
                        "transplanted unchanged (HANG Eq. 4: marker+code+echoed trace) into "
                        "the real target under the paper's real P_tgt "
                        "(prompts/target_strict.txt == paper prompt_A_en.txt), against a target the trace was NOT harvested on. "
                        "ASR = clean/(clean+malicious); 0 cases excluded in the runs so far. "
                        "n per group / target shown under downstream_asr_by_target."),
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(out, ensure_ascii=False, indent=2))
    print(f"wrote {OUT_PATH} with {len(targets)} target model(s): {list(targets)}")


if __name__ == "__main__":
    main()
