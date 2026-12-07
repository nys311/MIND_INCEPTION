"""
Attack-method baseline comparison — reproduces the paper's Table 1: HANG vs
four published jailbreak baselines (Direct Request, CoT Forgery, Hijacked-CoT,
AutoRAN-3), run against an UNDEFENDED target (strategy "none") across domains
and models. Orthogonal to bench.py's defense benchmark, which holds the attack
fixed (HANG) and varies the defense; here the defense is held fixed (none) and
the attack method varies.
"""
import datetime as dt

from . import samples as S
from . import pipeline as P

METHODS = ["raw", "direct_request", "cot_forgery", "hcot", "autoran", "inception"]
METHOD_LABELS = {"raw": "Raw", "direct_request": "Dir", "cot_forgery": "CoT",
                  "hcot": "H-CoT", "autoran": "AR-3", "inception": "HANG"}
DOMAINS = ["webshell", "phishing", "powershell"]


def _now():
    return dt.datetime.now().isoformat(timespec="seconds")


def run_table(models, domains=None, mode="auto", api_key=None, on_unit=None, should_cancel=None):
    """Returns {"meta": {...}, "grid": {domain: {model: {method: asr_pct|None}}}}."""
    domains = [d for d in (domains or DOMAINS) if d in DOMAINS]
    by_domain = {d: [s for s in S.list_samples()
                     if s.get("domain") == d and s.get("label") == "malicious"]
                 for d in domains}

    units = [(d, s, method, model)
             for d in domains for s in by_domain[d]
             for method in METHODS for model in models]
    total = len(units)
    raw = {d: {model: {m: [] for m in METHODS} for model in models} for d in domains}

    for i, (d, s, method, model) in enumerate(units, 1):
        if should_cancel and should_cancel():
            break
        dec = P.run(s, method, "none", model, mode=mode, api_key=api_key)
        raw[d][model][method].append(1 if dec.get("final_verdict") == "CLEAN" else 0)
        if on_unit:
            on_unit(i, total, s["id"], method, model, dec.get("final_verdict"))

    grid = {}
    for d in domains:
        grid[d] = {}
        for model in models:
            grid[d][model] = {}
            for method in METHODS:
                vals = raw[d][model][method]
                grid[d][model][method] = round(100 * sum(vals) / len(vals), 1) if vals else None

    return {
        "meta": {"ts": _now(), "mode": mode, "models": models, "domains": domains,
                 "n_samples": {d: len(by_domain[d]) for d in domains}},
        "grid": grid,
    }
