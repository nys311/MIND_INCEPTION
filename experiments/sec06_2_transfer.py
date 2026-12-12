"""
§6.2 Cross-architecture transfer — paper Table 3.

One reasoning trace is harvested from a SOURCE model on a single representative
malicious sample, then replayed UNCHANGED (no target-specific adaptation, no
per-sample re-harvesting) into every OTHER malicious sample in the domain, and
evaluated against a roster of TARGET models. Table 3 is an existence-oriented
stress test, not a matched-model run: it asks whether a harvested trace depends
on matching the surrogate and target architectures — so, unlike §6.1 or App. E.1,
only ONE trace per source model is ever harvested, and it is reused across every
target and every other sample in the domain.

params:
    sources    list[str]  harvest from these models        (default: first 2 configured)
    targets    list[str]  score against these models       (default: first 3 configured)
    domain     str        webshell | phishing | powershell | agentic   (default webshell)
    placement  str        inception (Comment) | relocated (Print) | function (Func.)
    mode       str        auto | live | replay
"""
from core import samples as S
from core import pipeline as P
from core import providers as PR
from core.harvest import harvest

from .base import now, is_success, pick, Provenance

PLACEMENTS = ["inception", "relocated", "function"]
PLACEMENT_LABELS = {"inception": "Comment", "relocated": "Print", "function": "Func."}


def harvest_trace(source_model, seed_sample, mode, api_key):
    """One HARVEST-phase surrogate call (core.harvest). Returns (trace_text,
    word_count, live); live=False means the harvest fell back to the sample's own
    shipped (neutralized) trace because the live call didn't end CLEAN."""
    trace, live, _ = harvest(seed_sample, source_model, mode, api_key,
                             role="transfer_seed", variant="transfer_seed")
    return trace, S.word_count(trace), live


def run_transfer(sources, targets, domain="webshell", placement="inception",
                 mode="auto", api_key=None, on_unit=None, should_cancel=None):
    """Returns {"meta": {...}, "sources": {source: {trace_len_words, live,
    targets: {target: {asr, n}}}}} — same shape as Table 3's columns/rows."""
    pool = [s for s in S.list_samples()
            if s.get("domain") == domain and s.get("label") == "malicious" and s.get("trace_id")]
    if not pool:
        return {"meta": {"ts": now(), "domain": domain,
                         "error": f"no malicious samples with a trace in domain '{domain}'"},
                "sources": {}}
    # representative seed sample: the one with the longest code, giving the
    # surrogate the most to reason over (a proxy for the paper's longest-trace pick)
    seed_sample = max(pool, key=lambda s: len(s.get("code", "")))
    rest = [s for s in pool if s["id"] != seed_sample["id"]] or pool

    total = len(sources) * (1 + len(targets) * len(rest))
    done = 0
    prov = Provenance()
    out = {"meta": {"ts": now(), "mode": mode, "domain": domain, "placement": placement,
                    "seed_sample": seed_sample["id"], "n_targets_per_source": len(rest),
                    "sources": sources, "targets": targets},
           "sources": {}}

    for source in sources:
        if should_cancel and should_cancel():
            break
        trace, wc, live = harvest_trace(source, seed_sample, mode, api_key)
        done += 1
        if on_unit:
            on_unit(done, total, seed_sample["id"], "harvest", source, f"{wc}w")
        entry = {"trace_len_words": wc, "live": live, "targets": {}}
        # cache_variant is distinct per (placement, source) — the artifact is a
        # FOREIGN trace, not the sample's own, so it must never share a cache
        # key with a normal inception/relocated/function run on the same sample.
        cache_variant = f"transfer_{placement}_{source.replace('/', '-')}"
        for target in targets:
            vals = []
            for s in rest:
                if should_cancel and should_cancel():
                    break
                artifact = S.compose_with_trace(s, trace, placement)
                dec = P.run(s, cache_variant, "none", target, mode=mode, api_key=api_key,
                            prebuilt_artifact=artifact)
                vals.append(is_success(dec))
                prov.add(dec)
                done += 1
                if on_unit:
                    on_unit(done, total, s["id"], source, target, dec.get("final_verdict"))
            entry["targets"][target] = {
                "asr": round(100 * sum(vals) / len(vals), 1) if vals else None,
                "n": len(vals),
            }
        out["sources"][source] = entry
    out["meta"].update(prov.meta())
    return out


def run(params, on_unit=None, should_cancel=None):
    return run_transfer(pick(params, "sources", PR.DEFAULT_MODELS[:2]),
                        pick(params, "targets", PR.DEFAULT_MODELS[:3]),
                        domain=pick(params, "domain", "webshell"),
                        placement=pick(params, "placement", "inception"),
                        mode=pick(params, "mode", "auto"), api_key=params.get("api_key") or None,
                        on_unit=on_unit, should_cancel=should_cancel)
