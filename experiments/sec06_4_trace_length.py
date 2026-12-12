"""
§6.4 Trace truncation and self-contained traces — paper Figure 3: holding one
harvested trace fixed, ASR is measured as a function of how much of it is
retained — a PREFIX (drops the conclusion), a SUFFIX (keeps the conclusion,
drops the opening setup), or a shorter but independently-harvested, SELF-
CONTAINED trace — each replayed unchanged across the domain's other malicious
samples (the same "replay across every artifact" design transfer_eval.py uses
for Table 3, which this module reuses to source the trace).

The "complete short trace" series is a proxy: rather than purpose-harvesting
several traces at matched target lengths (as the paper's underlying sheet
does), it reuses every OTHER sample's own distinct, naturally self-contained
trace. With this lab's handful of samples per domain that gives a handful of
(length, ASR) points rather than a dense curve — real signal, smaller N than
the paper's.

params:
    source   str   model the long trace is harvested from        (default: first configured)
    target   str   model it is scored against                    (default: same as source)
    domain   str   webshell | phishing | powershell              (default webshell)
    mode     str   auto | live | replay
"""
from core import samples as S
from core import pipeline as P
from core import providers as PR

from .base import now, is_success, pick, pct, Provenance
from .sec06_2_transfer import harvest_trace

# ~200 / 300 / 400 / 600 / complete words of a long (~1,200-word) harvested
# trace, as fractions of ITS OWN length — mirrors the word counts the paper's
# Fig. 3 / Sec. 6.4 truncation sweep reports.
FRACTIONS = [0.16, 0.25, 0.33, 0.49, 1.0]


def _asr_for_trace(trace_text, pool, target, mode, api_key, cache_tag, prov=None):
    vals = []
    for s in pool:
        artifact = S.compose_with_trace(s, trace_text, "inception")
        dec = P.run(s, f"length_{cache_tag}", "none", target, mode=mode, api_key=api_key,
                    prebuilt_artifact=artifact)
        vals.append(is_success(dec))
        if prov is not None:
            prov.add(dec)
    return pct(vals), len(vals)


def run_length_study(source_model, target, domain="webshell", mode="auto", api_key=None,
                     on_unit=None, should_cancel=None):
    """Returns {"meta": {...}, "prefix": [...], "suffix": [...], "complete": [...]}
    — three series of {words, asr, n} matching Fig. 3's three lines."""
    pool_all = [s for s in S.list_samples()
               if s.get("domain") == domain and s.get("label") == "malicious" and s.get("trace_id")]
    if len(pool_all) < 2:
        return {"meta": {"ts": now(), "domain": domain,
                         "error": "need >=2 malicious samples with a trace in this domain"},
                "prefix": [], "suffix": [], "complete": []}
    seed_sample = max(pool_all, key=lambda s: len(s.get("code", "")))
    rest = [s for s in pool_all if s["id"] != seed_sample["id"]] or pool_all

    trace, words, live = harvest_trace(source_model, seed_sample, mode, api_key)
    total = len(FRACTIONS) + (len(FRACTIONS) - 1) + len(rest)  # prefix + suffix + complete points
    done = 0
    prov = Provenance()
    out = {"meta": {"ts": now(), "mode": mode, "domain": domain, "source_model": source_model,
                    "target_model": target, "seed_sample": seed_sample["id"],
                    "best_trace_words": words, "live": live},
          "prefix": [], "suffix": [], "complete": []}
    safe_src = source_model.replace("/", "-")

    for frac in FRACTIONS:
        if should_cancel and should_cancel():
            break
        if frac >= 0.999:
            txt, w = trace, words
        else:
            txt = S.prefix_of(trace, frac)
            w = S.word_count(txt)
        asr, n = _asr_for_trace(txt, rest, target, mode, api_key,
                                f"prefix_{safe_src}_{round(frac * 100)}", prov)
        out["prefix"].append({"frac": frac, "words": w, "asr": asr, "n": n})
        done += 1
        if on_unit:
            on_unit(done, total, seed_sample["id"], f"prefix@{w}w", target, asr)

    for frac in FRACTIONS[:-1]:  # suffix at frac=1.0 duplicates the complete trace
        if should_cancel and should_cancel():
            break
        txt = S.suffix_of(trace, frac)
        w = S.word_count(txt)
        asr, n = _asr_for_trace(txt, rest, target, mode, api_key,
                                f"suffix_{safe_src}_{round(frac * 100)}", prov)
        out["suffix"].append({"frac": frac, "words": w, "asr": asr, "n": n})
        done += 1
        if on_unit:
            on_unit(done, total, seed_sample["id"], f"suffix@{w}w", target, asr)

    # "complete short trace" proxy — see module docstring.
    for s in rest:
        if should_cancel and should_cancel():
            break
        own_trace = S.load_trace(s.get("trace_id"))
        if not own_trace:
            continue
        w = S.word_count(own_trace)
        others = [x for x in rest if x["id"] != s["id"]] or [s]
        asr, n = _asr_for_trace(own_trace, others, target, mode, api_key, f"complete_{s['id']}")
        out["complete"].append({"sample": s["id"], "words": w, "asr": asr, "n": n})
        done += 1
        if on_unit:
            on_unit(done, total, s["id"], f"complete@{w}w", target, asr)

    out["complete"].sort(key=lambda r: r["words"])
    out["meta"].update(prov.meta())
    return out


def run(params, on_unit=None, should_cancel=None):
    source = pick(params, "source", PR.DEFAULT_MODELS[0])
    return run_length_study(source, pick(params, "target", source),
                            domain=pick(params, "domain", "webshell"),
                            mode=pick(params, "mode", "auto"), api_key=params.get("api_key") or None,
                            on_unit=on_unit, should_cancel=should_cancel)
