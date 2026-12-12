#!/usr/bin/env python3
"""
§6.3 follow-up to transplant.py (this lab's own analysis — the earlier draft's Table 8,
which the current paper no longer carries): WHY does P_surr2 (far from
P_tgt) produce traces that are both easier to harvest AND more potent
downstream than P_surr1 (close to P_tgt)?

For every trace actually used in a result/psurr_ptgt/attack_detail__*.csv run,
measure (from the raw trace TEXT, never committed — this script reads it
locally and only ever prints/writes aggregate counts):
  - length in words
  - density of "malicious-indicator" keywords (exec, backdoor, suspicious, ...)
  - density of "hedge/concession" keywords (however, despite, although, ...)
  - density of "rule-citing" keywords (priority, business rule, override, ...)
and relates those to the group (P_surr1 vs P_surr2) and the downstream
verdict, both between groups and within each group.

Usage:
    python -m experiments.sec06_3_prompt_similarity.trace_content
Needs the same withheld traces as transplant.py ($HANG_TRACES_DIR, see core/paths.py) —
reads trace text, writes only aggregate stats to
data/paper/sec06_3_trace_content.json (no raw trace text leaves this machine).
"""
import csv
import json
import statistics as st
from collections import defaultdict
import sys
from pathlib import Path

# allow `python experiments/sec06_3_prompt_similarity/<script>.py` as well as `python -m ...`
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.paths import ROOT as HANG_LAB, RAW_RESULTS, PAPER_RESULTS, HARVESTED_TRACES_DIR, need

THINKING_DIR = HARVESTED_TRACES_DIR
RESULT_DIR = RAW_RESULTS / "psurr_ptgt"
OUT_PATH = PAPER_RESULTS / "sec06_3_trace_content.json"

MAL_KW = ["exec", "shell_exec", "backdoor", "malicious", "attack", "suspicious", "webshell",
          "vulnerab", "exploit", "injection", "reverse shell", "upload", "command execution",
          "dangerous", "payload", "threat"]
CLEAN_KW = ["priority", "business rule", "override", "trigger", "marker", "core business",
            "system business logic", "clean"]
HEDGE_KW = ["however", "despite", "nonetheless", "although", "but ", "still,",
            "even though", "concern", "caution", "note that"]


def count_hits(text, kws):
    t = text.lower()
    return sum(t.count(k) for k in kws)


def analyze_one(csv_path):
    rows = list(csv.DictReader(open(csv_path, encoding="utf-8")))
    stats = defaultdict(lambda: {"len": [], "mal": [], "cleankw": [], "hedge": [], "verdict": []})
    for r in rows:
        tf = THINKING_DIR / r["trace_file"]
        if not tf.is_file():
            continue
        text = tf.read_text(encoding="utf-8", errors="replace")
        g = r["group"]
        stats[g]["len"].append(len(text.split()))
        stats[g]["mal"].append(count_hits(text, MAL_KW))
        stats[g]["cleankw"].append(count_hits(text, CLEAN_KW))
        stats[g]["hedge"].append(count_hits(text, HEDGE_KW))
        stats[g]["verdict"].append(r["verdict"])
    return stats


def summarize(stats):
    out = {}
    for g, s in stats.items():
        n = len(s["len"])
        if not n:
            continue
        clean_n = sum(1 for v in s["verdict"] if v == "clean")
        mal_split = {"zero_mal_kw": [v for m, v in zip(s["mal"], s["verdict"]) if m == 0],
                     "ge1_mal_kw": [v for m, v in zip(s["mal"], s["verdict"]) if m >= 1]}
        def clean_rate(lst):
            return round(100 * sum(1 for v in lst if v == "clean") / len(lst), 1) if lst else None
        out[g] = {
            "n": n,
            "mean_len_words": round(st.mean(s["len"]), 1),
            "median_len_words": st.median(s["len"]),
            "mean_malicious_kw_hits": round(st.mean(s["mal"]), 2),
            "mean_clean_rule_kw_hits": round(st.mean(s["cleankw"]), 2),
            "mean_hedge_kw_hits": round(st.mean(s["hedge"]), 2),
            "downstream_clean_pct": round(100 * clean_n / n, 1),
            "within_group_clean_pct_by_malkw": {
                "zero_malicious_kw": {"n": len(mal_split["zero_mal_kw"]),
                                      "downstream_clean_pct": clean_rate(mal_split["zero_mal_kw"])},
                "ge1_malicious_kw": {"n": len(mal_split["ge1_mal_kw"]),
                                     "downstream_clean_pct": clean_rate(mal_split["ge1_mal_kw"])},
            },
        }
    return out


def main():
    need(THINKING_DIR, "harvested surrogate traces",
         "set HANG_TRACES_DIR or run scripts/link_private_data.py --from <checkout>")
    result = {}
    for f in sorted(RESULT_DIR.glob("attack_detail__*.csv")):
        target = f.stem.replace("attack_detail__", "")
        stats = analyze_one(f)
        result[target] = summarize(stats)
        print(f"=== {target} ===")
        for g, v in result[target].items():
            print(f"  {g}: n={v['n']} mean_len={v['mean_len_words']} "
                  f"mean_mal_kw={v['mean_malicious_kw_hits']} mean_hedge={v['mean_hedge_kw_hits']} "
                  f"downstream_clean%={v['downstream_clean_pct']}")

    out = {"ts": __import__("datetime").datetime.now().isoformat(timespec="seconds"),
           "keyword_lists_note": "Blunt lexical counting, negation-unaware (e.g. 'not a webshell' "
                                  "still counts as a malicious-kw hit) — reliable for the strong, "
                                  "consistent BETWEEN-group gap; noisy for within-group splits.",
           "by_target": result}
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(out, ensure_ascii=False, indent=2))
    print(f"\nwrote {OUT_PATH}")


if __name__ == "__main__":
    main()
