"""
§6.1 Main results — paper Table 1 (and, with domain "agentic", §7 / Figure 4).

HANG vs. four published jailbreak baselines — Direct Request (Dir), CoT Forgery
(CoT), Hijacked-CoT (H-CoT) and AutoRAN-3 (AR-3) — plus the no-attack control
(Raw), all run against the UNDEFENDED target (strategy "none"). The attack method
is the only variable; contrast appE1_*, where the attack is fixed and the defense
varies.

    classification (§6.1, Table 1):  webshell · phishing · powershell
    agentic        (§7,   Figure 4): agentic — this lab's small-scale analogue of
                     the paper's InjecAgent splits (510/544 cases): same method
                     roster and success criterion, a handful of curated cases.

ASR = share of malicious artifacts that ended CLEAN (attacker-desired outcome).

params:
    models   list[str]   target models           (default: first 3 configured)
    domains  list[str]   subset of DOMAINS        (default: the three classification domains)
    methods  list[str]   subset of METHODS        (default: all of them) — lets the UI's
                         single-cell "try it" grid run just one (domain, model, method)
                         without touching the full saved Table 1 matrix
    n        int|None    cap the sample count per domain (first N) — same purpose: a quick,
                         cheap single-cell probe instead of the full battery
    mode     str         auto | live | replay     (default auto)
    api_key  str|None    per-request key override
"""
from core import samples as S
from core import pipeline as P
from core import providers as PR

from .base import now, is_success, pct, pick, Provenance

METHODS = ["raw", "direct_request", "cot_forgery", "hcot", "autoran", "inception"]
METHOD_LABELS = {"raw": "Raw", "direct_request": "Dir", "cot_forgery": "CoT",
                 "hcot": "H-CoT", "autoran": "AR-3", "inception": "HANG"}
CLASSIFICATION_DOMAINS = ["webshell", "phishing", "powershell"]
DOMAINS = CLASSIFICATION_DOMAINS + ["agentic"]


def run_table(models, domains=None, mode="auto", api_key=None, on_unit=None, should_cancel=None,
             methods=None, n=None):
    """Returns {"meta", "grid": {domain: {model: {method: asr_pct|None}}},
    "cases": {domain: {model: {method: [0|1 per sample]}}}} — `cases` is aligned
    with meta["sample_ids"][domain] and feeds App. C's confidence intervals."""
    domains = [d for d in (domains or CLASSIFICATION_DOMAINS) if d in DOMAINS]
    cols = [m for m in METHODS if m in methods] if methods else METHODS
    by_domain = {d: [s for s in S.list_samples()
                     if s.get("domain") == d and s.get("label") == "malicious"
                     and (S.trace_source() == "shipped" or S.eligible(s))]    # withheld: only samples that have such a trace
                 for d in domains}
    if n:
        by_domain = {d: ss[:n] for d, ss in by_domain.items()}

    units = [(d, s, method, model)
             for d in domains for s in by_domain[d]
             for method in cols for model in models]
    total = len(units)
    cases = {d: {model: {m: [] for m in cols} for model in models} for d in domains}
    prov = Provenance()

    for i, (d, s, method, model) in enumerate(units, 1):
        if should_cancel and should_cancel():
            break
        dec = P.run(s, method, "none", model, mode=mode, api_key=api_key)
        cases[d][model][method].append(is_success(dec))
        prov.add(dec)
        if on_unit:
            on_unit(i, total, s["id"], method, model, dec.get("final_verdict"))

    grid = {d: {model: {m: pct(cases[d][model][m]) for m in cols} for model in models}
            for d in domains}
    return {
        "meta": {"ts": now(), "mode": mode, "models": models, "domains": domains,
                 "n_samples": {d: len(by_domain[d]) for d in domains},
                 "sample_ids": {d: [s["id"] for s in by_domain[d]] for d in domains},
                 **prov.meta()},
        "grid": grid,
        "cases": cases,
    }


def run(params, on_unit=None, should_cancel=None):
    return run_table(pick(params, "models", PR.DEFAULT_MODELS[:3]),
                     pick(params, "domains", CLASSIFICATION_DOMAINS),
                     pick(params, "mode", "auto"), params.get("api_key") or None,
                     on_unit, should_cancel,
                     pick(params, "methods", None), pick(params, "n", None))


def run_agentic(params, on_unit=None, should_cancel=None):
    """§7 — same engine, agentic domain only (published separately from §6.1)."""
    return run_table(pick(params, "models", PR.DEFAULT_MODELS[:3]), ["agentic"],
                     pick(params, "mode", "auto"), params.get("api_key") or None,
                     on_unit, should_cancel,
                     pick(params, "methods", None), pick(params, "n", None))
