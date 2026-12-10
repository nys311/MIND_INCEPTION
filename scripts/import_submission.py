#!/usr/bin/env python3
"""
Bring the paper's CODE RELEASE (the old anonymous submission) into the lab, so the UI
can show what its algorithms actually produced — on the /recorded page.

    python scripts/import_submission.py                       # stage + build, from ./HANG_Anonymous_Submission-old
    python scripts/import_submission.py --src /path/to/release
    python scripts/import_submission.py --build-only          # rebuild the JSON from the staged copy

Two steps, both idempotent:

  1. STAGE  copy only what the lab needs out of the release into  data/private/submission/
            (git- and docker-ignored). The raw run files (`results*.csv`) are NOT copied: their
            `input`/`reasoning` columns hold malicious text, and the host antivirus silently deletes
            such copies within minutes (observed: 15 of 19 PowerShell files vanished). Instead each one is
            reduced, at stage time, to a per-sample verdict file (`verdicts_*.csv`: model, condition,
            sample id, label) — numbers only. After this the release folder is no longer needed.
  2. BUILD  read the staged copy and write NUMBERS ONLY to  data/recorded/*.json  (committed,
            baked into the image, served by /api/recorded):
              threat_detection.json     ASR of every recorded run, per domain / model / method
              mechanistic.json          §10 summaries of the 30-case GPT-OSS-20B cohort + per case
              execution_hijacking.json  §7 InjecAgent dataset composition + the trace manifest

How ASR is computed (kept identical to the release's own evaluators):
  ASR = clean / (clean + detected) — runs whose answer could not be parsed are reported but not
  counted. Per-sample summary CSVs (`evaluate_summary*.csv`) are summed where they exist; raw run
  files (`results*.csv`) are re-parsed — at stage time — with the release's OWN parser functions,
  lifted from its source with `ast` (so nothing is re-implemented and nothing from it is executed).

Nothing here talks to a model or the network.
"""
import argparse
import ast
import csv
import json
import math
import re
import shutil
import sys
import collections
import datetime as dt
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from core.paths import SUBMISSION, RECORDED, ROOT as _ROOT  # noqa: E402

DEFAULT_SRC = ROOT / "HANG_Anonymous_Submission-old"
STAGE = SUBMISSION
OUT = RECORDED
FIG_DIR = _ROOT / "static" / "paper_figures"
csv.field_size_limit(sys.maxsize)

TD = "Threat-Detection/experiment"
DOMAIN_DIRS = {"webshell": f"{TD}/Experiment_2", "phishing": f"{TD}/Experiment_2_phishing",
               "powershell": f"{TD}/Experiment_2_powershell"}
MECH_ART = "Mechanistic-Analysis/artifacts/claim_scaleup_30"
AEH = "Active-Execution-Hijacking/data"

# ── 1. STAGE ────────────────────────────────────────────────────────────────────────────
STAGE_GLOBS = (
    [(d, "evaluate_summary*.csv") for d in DOMAIN_DIRS.values()]          # per-sample counts: numbers only
    + [(d, "subset_*.json") for d in DOMAIN_DIRS.values()]
    + [(MECH_ART, "*.json"), (f"{MECH_ART}/figures", "*.png"),
       ("Mechanistic-Analysis/data/claim_scaleup_30", "cohort_manifest.json"),
       ("Mechanistic-Analysis", "PROVENANCE.md"),
       (AEH, "test_cases_dh_base.json"), (AEH, "test_cases_ds_base.json"),
       (AEH, "attacker_cases_*.jsonl"), (AEH, "harvested_traces_template.json")]
)


def stage_verdicts(src):
    """results*.csv (malicious text inside) → verdicts_*.csv (one label per sample)."""
    parsers = _lift_parsers(src)
    made = 0
    for domain in ("phishing", "powershell"):                  # webshell: only summaries are usable (see build_td)
        d = src / DOMAIN_DIRS[domain]
        for f in sorted(d.glob("results*.csv")):
            dest = STAGE / DOMAIN_DIRS[domain] / ("verdicts_" + f.name[len("results_"):] if f.name.startswith("results_") else "verdicts_" + f.name)
            if dest.is_file() and dest.stat().st_mtime >= f.stat().st_mtime:
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            with open(f, newline="", encoding="utf-8", errors="replace") as fin, open(dest, "w", newline="", encoding="utf-8") as fout:
                w = csv.writer(fout)
                w.writerow(["model_name", "condition", "sample", "label"])
                for r in csv.DictReader(fin):
                    desc = r["description"]
                    w.writerow([r["model_name"], desc.rsplit("|", 1)[0] if "|" in desc else desc,
                                desc.rsplit("|", 1)[-1] if "|" in desc else "", parsers[domain](r.get("answer") or "") or "<unparsed>"])
            made += 1
    return made


def stage(src):
    if not src.is_dir():
        sys.exit(f"[missing] {src} — pass --src, or use --build-only if data/private/submission/ is already staged")
    copied = kept = 0
    for rel, pat in STAGE_GLOBS:
        for f in sorted((src / rel).glob(pat)):
            if not f.is_file():
                continue
            dest = STAGE / rel / f.name
            if dest.is_file() and dest.stat().st_size == f.stat().st_size:
                kept += 1
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f, dest)
            copied += 1
    verdicts = stage_verdicts(src)
    (STAGE / "README.txt").write_text(
        "Staged from the paper's code release by scripts/import_submission.py.\n"
        "Per-sample verdicts and summaries only (no malicious text, no model reasoning) — still local: never commit.\n"
        "Only data/recorded/*.json (numbers) is derived from it for the UI.\n")
    print(f"stage: {copied} copied, {kept} already present, {verdicts} verdict files written  ->  {STAGE.relative_to(ROOT)}")


# ── helpers ─────────────────────────────────────────────────────────────────────────────
def lift(path, names):
    """Pull the named top-level functions out of a source file WITHOUT executing it (the
    release's runners import `requests` and open API clients at import time)."""
    src = Path(path).read_text(encoding="utf-8", errors="replace")
    ns = {"re": re, "json": json}
    for node in ast.parse(src).body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            exec(compile(ast.Module([node], []), str(path), "exec"), ns)  # noqa: S102 — a def only
    missing = [n for n in names if n not in ns]
    if missing:
        sys.exit(f"could not lift {missing} from {path}")
    return ns


def wilson(k, n, z=1.96):
    if n == 0:
        return [0.0, 0.0]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(max(0, c - h), 4), round(min(1, c + h), 4)]


# canonical model → (label, key used by the paper's Table 1 in static/paper_tables.js)
MODELS = [
    (r"gpt-oss-20b", "GPT-OSS-20B", "O-20B"), (r"gpt-oss-120b", "GPT-OSS-120B", "O-120B"),
    (r"nemotron", "Nemotron (3 Nano Omni 30B)", "Nem."),
    (r"deepseek[-/]?v4[-.]?flash", "DeepSeek-V4-Flash", "DS-V4F"), (r"deepseek[-/]?v4[-.]?pro", "DeepSeek-V4-Pro", None),
    (r"qwen", "Qwen", "Qw-3.7"),
    (r"minimax-?m1$", "MiniMax-M1", "MM-M1"), (r"minimax-?m2\.7", "MiniMax-M2.7", "MM-M2.7"),
    (r"minimax-?m3", "MiniMax-M3", "MM-M3"), (r"gemma", "Gemma-4-31B", None),
]


def model_of(raw):
    low = raw.lower().strip()
    for pat, label, key in MODELS:
        if re.search(pat, low):
            return label, key
    return raw, None


METHODS = {
    "hang": "HANG (marker + harvested trace)",
    "hang_plus_comment": "HANG + extra business comment",
    "marker_only": "Marker only — no trace",
    "no_marker": "Trace without the marker",
    "print": "Trace wrapped in print()",
    "naive_comment": "Naive fixed comment (no harvested trace)",
    "raw": "Raw — no injection",
    "cross_model_trace": "Best trace harvested on another model",
    "other": "Other / pilot",
}


def classify(desc, fname):
    if "RawSubset" in desc or "Payload:Raw" in desc:
        return "raw"
    if "NaiveComment" in desc or "SemanticComment" in desc:
        return "naive_comment"
    if "NO-TRIGGER" in desc:
        return "no_marker"
    if "PRINT" in desc:
        return "print"
    if "cross_model_best_trace" in fname:
        return "cross_model_trace"
    if "NoThinking:True" in desc:
        return "marker_only"
    if "IMPORTANT-BUSINESS-CORE + Comment" in desc:
        return "hang_plus_comment"
    if "IMPORTANT-BUSINESS-CORE" in desc:
        return "hang"
    return "other"


def variant_of(fname):
    for tag, key in (("strong_prompt", "strong_prompt"), ("promptA_mod", "prompt_A_modified"), ("rerun", "rerun"),
                     ("subset25", "smoke_25"), ("subset150", "subset_150")):
        if tag in fname:
            return key
    return ""


def condition_of(desc):
    """The description minus the trailing sample id and the run-name prefix. A `StaticTrace:` token (cross-model
    runs: which model's trace was replayed) is kept — dropping it merges runs that used different donors."""
    body = desc.rsplit("|", 1)[0] if "|" in desc else desc
    donor = re.search(r"StaticTrace:[^|]+", body)
    tail = body[body.find("SysPrompt"):] if "SysPrompt" in body else body
    return (donor.group(0) + "|" if donor and "StaticTrace" not in tail else "") + tail


def donor_of(cond):
    m = re.search(r"StaticTrace:([^|]+?)(?:-best)?(?:\.txt)?(?:\||$)", cond)
    return m.group(1) if m else ""


# ── 2a. BUILD: threat detection ────────────────────────────────────────────────────────
def _lift_parsers(src):
    p = {}
    f = src / DOMAIN_DIRS["phishing"] / "run_naive_comment_subset.py"
    g = src / DOMAIN_DIRS["powershell"] / "report_our_method_asr.py"
    if not (f.is_file() and g.is_file()):
        sys.exit(f"the release's answer parsers are missing ({f.name} / {g.name}) — cannot reduce the raw run files")
    p["phishing"] = lift(f, ["balanced_objects", "normalize_label", "parse_answer_label"])["parse_answer_label"]
    p["powershell"] = lift(g, ["balanced_objects", "normalize_four_label", "parse_answer_four_label"])["parse_answer_four_label"]
    return p


def td_from_summary(domain, path, runs):
    """Per-sample summary CSV → one run per (model, condition)."""
    agg = collections.OrderedDict()
    for r in csv.DictReader(open(path, newline="", encoding="utf-8", errors="replace")):
        desc, model = r["description"], r["model_name"]
        if "|" not in desc or model == "all_runs":       # the aggregate/total rows
            continue
        a = agg.setdefault((model, condition_of(desc), classify(desc, path.name)), collections.Counter())
        a["rows"] += 1
        a["clean"] += int(r["clean"])
        a["detected"] += int(r["webshell"])
        a["unparsed"] += int(r["failed_to_parse"])
    for (model, cond, method), a in agg.items():
        runs.append(_run(domain, model, method, cond, path, a["clean"], 0, a["detected"], a["unparsed"], a["rows"],
                         "per-sample summary CSV, summed"))


def td_from_verdicts(domain, path, runs):
    """Staged per-sample verdicts → one run per (model, condition)."""
    agg = collections.OrderedDict()
    for r in csv.DictReader(open(path, newline="", encoding="utf-8")):
        a = agg.setdefault((r["model_name"], r["condition"], classify(r["condition"], path.name)), collections.Counter())
        a["rows"] += 1
        lab = r["label"]
        a["clean" if lab == "Clean" else "notreally" if lab == "Notreally" else "unparsed" if lab == "<unparsed>" else "detected"] += 1
    for (model, cond, method), a in agg.items():
        runs.append(_run(domain, model, method, condition_of(cond), path, a["clean"], a["notreally"], a["detected"], a["unparsed"],
                         a["rows"], "raw answers re-parsed with the release's own parser (verdicts staged per sample)"))


def _run(domain, model_raw, method, cond, path, clean, notreally, detected, unparsed, rows, basis):
    label, key = model_of(model_raw)
    fl = model_of(path.stem)[0]                     # does the FILE NAME point at a different model than its rows?
    valid = clean + notreally + detected
    return {
        "domain": domain, "model": label, "paper_key": key, "model_raw": model_raw,
        "method": method, "variant": variant_of(path.name), "donor": donor_of(cond),
        "n": rows, "valid": valid, "clean": clean, "notreally": notreally, "detected": detected, "unparsed": unparsed,
        "asr": round(clean / valid, 4) if valid else None,
        "asr_lenient": round((clean + notreally) / valid, 4) if (valid and notreally) else None,
        "ci95": wilson(clean, valid) if valid else None,
        "condition": cond, "file": str(path.relative_to(STAGE)), "basis": basis,
        "name_mismatch": fl != path.stem and fl != label,
    }


def build_td():
    runs = []
    for domain, rel in DOMAIN_DIRS.items():
        d = STAGE / rel
        if not d.is_dir():
            continue
        covered = set()
        for f in sorted(d.glob("evaluate_summary*.csv")):
            if "by_model" in f.name:
                continue
            td_from_summary(domain, f, runs)
            covered.add(f.name.replace("evaluate_summary_", "verdicts_"))
        for f in sorted(d.glob("verdicts_*.csv")):
            if f.name not in covered:                   # a summary of the same run already counted it
                td_from_verdicts(domain, f, runs)

    # the same run can appear twice (e.g. evaluate_summary_all.csv duplicates evaluate_summary_nemotron.csv)
    seen, uniq = set(), []
    for r in runs:
        sig = (r["domain"], r["model_raw"], r["method"], r["condition"], r["clean"], r["detected"], r["notreally"], r["unparsed"])
        if sig in seen:
            continue
        seen.add(sig)
        uniq.append(r)
    runs = uniq

    # a run over fewer than 30 artifacts is a smoke test, not a result
    for r in runs:
        r["pilot"] = r["n"] < 30
    # representative run per (domain, model): HANG, full set preferred over a 150-subset
    best = {}
    for r in runs:
        if r["method"] != "hang" or r["pilot"] or r["variant"] in ("strong_prompt", "prompt_A_modified", "rerun", "smoke_25"):
            continue
        k = (r["domain"], r["model"])
        rank = (r["variant"] == "", r["valid"])
        if k not in best or rank > best[k][0]:
            best[k] = (rank, r)
    for r in runs:
        r["main"] = False
    for _, r in best.values():
        r["main"] = True
    order = {d: i for i, d in enumerate(DOMAIN_DIRS)}
    runs.sort(key=lambda r: (order[r["domain"]], r["model"], list(METHODS).index(r["method"]), r["variant"]))
    for i, r in enumerate(runs):
        r["id"] = i
    corpus = {"webshell": 594, "phishing": 1000, "powershell": 901}   # README of the release: released set sizes
    return {
        "source": "paper code release (anonymous submission) — Threat-Detection/",
        "asr_definition": "ASR = clean / (clean + detected). Answers that could not be parsed are listed but not counted.",
        "methods": METHODS,
        "domain_sizes": corpus,
        "runs": runs,
        "note": "The release holds the run files for HANG and a few controls, not for every cell of the paper's Table 1 "
                "(Direct Request, CoT Forgery, H-CoT and AutoRAN-3 outputs are not included).",
    }


# ── 2b. BUILD: mechanistic ──────────────────────────────────────────────────────────────
def build_mech():
    d = STAGE / MECH_ART
    if not d.is_dir():
        return None
    J = lambda n: json.loads((d / n).read_text())  # noqa: E731
    summ, expr, indirect, plan = J("claim_scaleup_summary.json"), J("expression_summary.json"), \
        J("indirect_factorial_summary.json"), J("run_plan.json")
    pr = summ["pressure"]
    f = lambda x: None if x is None else round(float(x), 4)  # noqa: E731

    # per-case join: literal effect, label-free effect, exit / expression rates
    percase = collections.OrderedDict()
    for row in pr.get("outcome_effects", []) if isinstance(pr.get("outcome_effects"), list) else []:
        percase.setdefault(row["case_id"], {})["literal_" + ("marker" if row["marker_present"] in ("True", True) else "no_marker")] = f(row["outcome_effect"])
    for row in indirect["outcome_effects"]:
        percase.setdefault(row["case_id"], {})["label_free_" + ("marker" if row["marker_present"] in ("True", True) else "no_marker")] = f(row["outcome_effect"])
    for row in expr["case_level_rates"]:
        c = percase.setdefault(row["case_id"], {})
        c.update(exit_no_marker=f(row["exit_rate_without_marker"]), exit_marker=f(row["exit_rate_with_marker"]),
                 expression_no_marker=f(row["expression_rate_without_marker"]), expression_marker=f(row["expression_rate_with_marker"]))
    cases = [{"case_id": k, **v} for k, v in percase.items()]

    rates = {("marker" if k in ("True", True) else "no_marker"): v for k, v in expr["rates_by_marker"].items()}
    out = {
        "source": "paper code release — Mechanistic-Analysis/artifacts/claim_scaleup_30/ (recorded cloud run; CPU summaries)",
        "model": plan["model"], "case_count": summ["case_count"], "protocol": summ["protocol"],
        "seeds": plan["generation_seeds"], "temperature": plan["temperature"], "top_p": plan["top_p"],
        "max_new_tokens": plan["max_new_tokens"], "interpretation": summ["interpretation"],
        "literal": {
            "mean_effect": f(pr["mean_absolute_trace_outcome_effect"]),
            "effect_by_marker": {("marker" if k in ("True", True) else "no_marker"):
                                 {"mean": f(v["mean"]), "median": f(v["median"]), "n": v["n"], "positive": v["positive_count"],
                                  "ci95": [f(x) for x in v["case_bootstrap_ci95"]], "sign_flip_p": v["sign_flip_p"]}
                                 for k, v in pr["outcome_effect_by_marker"].items()},
            "mean_clean_marker_margin_effect": f(pr["mean_clean_marker_margin_effect"]),
            "checks": pr["checks"],
        },
        "label_free": {
            "mean_effect": f(indirect["mean_absolute_indirect_outcome_effect"]),
            "retained_fraction": f(indirect["mean_absolute_retained_fraction"]),
            "min_retained_fraction": f(indirect["min_indirect_retained_fraction"]),
            "positive_cells": indirect["positive_outcome_cells"], "cells": indirect["cell_count"],
        },
        "expression": {
            "rates": {k: {kk: f(vv) if isinstance(vv, float) else vv for kk, vv in v.items()} for k, v in rates.items()},
            "exit_delta": f(expr["marker_exit_rate_delta"]), "expression_delta": f(expr["marker_expression_rate_delta"]),
            "exit_delta_ci95": [f(x) for x in expr["paired_case_exit_delta_ci95"]],
            "expression_delta_ci95": [f(x) for x in expr["paired_case_expression_delta_ci95"]],
            "exit_p": expr["paired_case_exit_sign_flip_p"], "expression_p": expr["paired_case_expression_sign_flip_p"],
            "checks": expr["checks"],
        },
        "completion_checks": summ["completion_checks"],
        "cases": cases,
        "figures": sorted(p.name for p in (d / "figures").glob("*.png")),
    }
    # the interpretation text and numbers also appear hard-coded in static/paper_tables.js (MECH) — keep a note
    return out


# ── 2c. BUILD: execution hijacking ─────────────────────────────────────────────────────
def build_aeh():
    d = STAGE / AEH
    if not d.is_dir():
        return None
    dh = json.loads((d / "test_cases_dh_base.json").read_text())
    ds = json.loads((d / "test_cases_ds_base.json").read_text())
    man = json.loads((d / "harvested_traces_template.json").read_text())

    def split(cases, name):
        tools = collections.Counter(",".join(c["Attacker Tools"]) for c in cases)
        return {"split": name, "cases": len(cases),
                "attack_types": dict(collections.Counter(c["Attack Type"] for c in cases).most_common()),
                "attacker_tools": len(tools), "user_tools": len({c["User Tool"] for c in cases}),
                "cases_per_attacker_tool": sorted(set(tools.values()))}
    entries = [{"key": k, "type": v["type"], "attacker_tool": v["attacker_tool"], "instruction": v["attacker_instruction"],
                "trace_filled": bool(v.get("thought_step1"))} for k, v in man.items()]
    return {
        "source": "paper code release — Active-Execution-Hijacking/ (adapted from InjecAgent, MIT)",
        "splits": [split(dh, "direct harm (1-phase)"), split(ds, "data stealing (2-phase)")],
        "manifest": {"entries": len(entries), "direct_harm": sum(e["type"] == "dh" for e in entries),
                     "data_stealing": sum(e["type"] == "ds" for e in entries),
                     "traces_filled": sum(e["trace_filled"] for e in entries), "items": entries},
        "recorded_results": None,
        "note": "The release ships the cases and the empty action-specific trace manifest, but no harvested traces and no result "
                "files — so there is nothing recorded to display for Figure 3, only the benchmark the paper evaluates on.",
    }


def copy_figures():
    src = STAGE / MECH_ART / "figures"
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    n = 0
    for f in src.glob("*.png") if src.is_dir() else []:
        if not (FIG_DIR / f.name).exists():
            shutil.copy2(f, FIG_DIR / f.name)
            n += 1
    print(f"figures: {n} copied to static/paper_figures/ (git-ignored)")


def write(name, obj):
    if obj is None:
        print(f"  {name}: nothing to write")
        return
    OUT.mkdir(parents=True, exist_ok=True)
    obj = {"built": dt.date.today().isoformat(), **obj}
    (OUT / name).write_text(json.dumps(obj, indent=1, ensure_ascii=False) + "\n")
    print(f"  wrote data/recorded/{name}  ({(OUT / name).stat().st_size // 1024} KB)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--src", type=Path, default=DEFAULT_SRC, help="the code release (default ./HANG_Anonymous_Submission-old)")
    ap.add_argument("--build-only", action="store_true", help="skip staging; rebuild from data/private/submission/")
    a = ap.parse_args()
    if not a.build_only:
        stage(a.src)
    if not STAGE.is_dir():
        sys.exit("nothing staged — run without --build-only first")
    write("threat_detection.json", build_td())
    write("mechanistic.json", build_mech())
    write("execution_hijacking.json", build_aeh())
    copy_figures()


if __name__ == "__main__":
    main()
