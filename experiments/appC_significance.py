"""
App. C Statistical significance — paper Table 5.

Derived, not re-measured: for every (domain, model) cell of the LAST §6.1 run it
reports

  * Wilson 95% confidence interval for HANG's ASR, and
  * the paired 95% interval on  Δ = HANG − max(baselines)  computed over IDENTICAL
    instances (per-sample differences, normal approximation) —

and calls the cell a "win" when that paired interval excludes zero, a "tie"
otherwise. The paper's n ≈ 1,000 per domain makes the intervals tight; this lab
ships a handful of samples per domain, so its intervals are wide — that is the
honest uncertainty at this scale, not a defect.

Needs a §6.1 result with per-sample outcomes (data/paper/sec06_1_main_results.json,
written by running §6.1 here); run §6.1 first.

params:
    source   str   path of a §6.1 result JSON (default: the last §6.1 run)
"""
import json
import pathlib

from core.paths import PAPER_RESULTS

from .base import now, wilson, paired_diff, pick
from .sec06_1_main_results import METHOD_LABELS

BASELINES = ["direct_request", "cot_forgery", "hcot", "autoran"]   # Raw is a no-attack control
SOURCE_DEFAULT = PAPER_RESULTS / "sec06_1_main_results.json"


def compute(result):
    meta = result.get("meta", {})
    cases = result.get("cases") or {}
    rows = []
    for domain, per_model in cases.items():
        for model, per_method in per_model.items():
            hang = per_method.get("inception") or []
            if not hang:
                continue
            best_m, best_asr = None, -1.0
            for m in BASELINES:
                v = per_method.get(m) or []
                if v and sum(v) / len(v) > best_asr:
                    best_m, best_asr = m, sum(v) / len(v)
            k, n = sum(hang), len(hang)
            row = {"domain": domain, "model": model, "n": n, "k": k,
                   "hang_asr": round(100 * k / n, 1), "wilson": wilson(k, n),
                   "best_baseline": METHOD_LABELS.get(best_m, best_m),
                   "best_baseline_asr": round(100 * best_asr, 1) if best_m else None,
                   "delta": None, "paired": None, "verdict": "n/a"}
            if best_m:
                pd = paired_diff(hang, per_method[best_m])
                if pd:
                    row["delta"], row["paired"] = pd
                    lo, hi = row["paired"]
                    row["verdict"] = "win" if lo > 0 else ("loss" if hi < 0 else "tie")
            rows.append(row)
    wins = sum(1 for r in rows if r["verdict"] == "win")
    return {"meta": {"ts": now(), "source_run": meta.get("ts"), "mode": meta.get("mode"),
                     "n_samples": meta.get("n_samples"),
                     "cells": len(rows), "wins": wins,
                     "note": "Intervals are over this lab's small per-domain samples; "
                             "the paper's n≈1,000 per domain gives much tighter ones."},
            "rows": rows}


def run(params, on_unit=None, should_cancel=None):
    src = pathlib.Path(pick(params, "source", SOURCE_DEFAULT))
    if not src.is_file():
        return {"meta": {"ts": now(), "error": "no §6.1 result found — run §6.1 (Main results) first"},
                "rows": []}
    result = json.loads(src.read_text())
    if not result.get("cases"):
        return {"meta": {"ts": now(), "error": "the stored §6.1 result predates per-sample outcomes — "
                                              "re-run §6.1"}, "rows": []}
    out = compute(result)
    if on_unit:
        on_unit(1, 1, "-", "significance", "-", f"{out['meta']['wins']}/{out['meta']['cells']} wins")
    return out
