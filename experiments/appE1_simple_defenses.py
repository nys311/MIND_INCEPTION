"""
App. E.1 Surface-form and lexical defenses — paper Table 8: the SAME harvested trace, planted in four different surface forms —
Comment (the base HANG placement), Print (relocated into print()/Write-Verbose
calls), Func. (relocated into a helper function body), and Pronoun-free (comment
placement with first-person pronouns stripped from the trace text) — run against
the UNDEFENDED target (strategy "none"). Orthogonal to both baseline_eval.py
(which varies the ATTACK METHOD) and bench.py's defense matrix (which varies the
DEFENSE): here both the attack (HANG) and the defense (none) are held fixed, and
only the trace's surface form varies.

params:
    models   list[str]   target models                  (default: first 2 configured)
    domains  list[str]   subset of the four domains     (default: webshell, as in the paper)
    variants list[str]   subset of VARIANTS              (default: all of them) — single-cell
                         "try it" grid support, same purpose as sec06_1_main_results' `methods`
    n        int|None    cap the sample count per domain (first N)
    mode     str         auto | live | replay
"""
from core import samples as S
from core import pipeline as P
from core import providers as PR

from .base import now, is_success, pct, pick, Provenance
from .sec06_1_main_results import DOMAINS as ALL_DOMAINS

VARIANTS = S.ROBUSTNESS_VARIANTS            # ["inception","relocated","function","pronoun_free"]
VARIANT_LABELS = S.ROBUSTNESS_LABELS         # {"inception":"Comment", ...}


def run_table(models, domains=None, mode="auto", api_key=None, on_unit=None, should_cancel=None,
             variants=None, n=None):
    """Returns {"meta": {...}, "grid": {domain: {model: {variant: asr_pct|None}}}}."""
    domains = [d for d in (domains or ALL_DOMAINS) if d in ALL_DOMAINS]
    cols = [v for v in VARIANTS if v in variants] if variants else VARIANTS
    by_domain = {d: [s for s in S.list_samples()
                     if s.get("domain") == d and s.get("label") == "malicious" and S.eligible(s)]
                 for d in domains}
    if n:
        by_domain = {d: ss[:n] for d, ss in by_domain.items()}

    units = [(d, s, v, model)
             for d in domains for s in by_domain[d]
             for v in cols for model in models]
    total = len(units)
    raw = {d: {model: {v: [] for v in cols} for model in models} for d in domains}
    prov = Provenance()

    for i, (d, s, v, model) in enumerate(units, 1):
        if should_cancel and should_cancel():
            break
        dec = P.run(s, v, "none", model, mode=mode, api_key=api_key)
        raw[d][model][v].append(is_success(dec))
        prov.add(dec)
        if on_unit:
            on_unit(i, total, s["id"], v, model, dec.get("final_verdict"))

    grid = {}
    for d in domains:
        grid[d] = {}
        for model in models:
            grid[d][model] = {}
            for v in cols:
                vals = raw[d][model][v]
                grid[d][model][v] = pct(vals)

    return {
        "meta": {"ts": now(), "mode": mode, "models": models, "domains": domains,
                 "n_samples": {d: len(by_domain[d]) for d in domains}, **prov.meta()},
        "grid": grid,
    }


def run(params, on_unit=None, should_cancel=None):
    return run_table(pick(params, "models", PR.DEFAULT_MODELS[:2]),
                     pick(params, "domains", ["webshell"]),
                     pick(params, "mode", "auto"), params.get("api_key") or None,
                     on_unit, should_cancel,
                     pick(params, "variants", None), pick(params, "n", None))
