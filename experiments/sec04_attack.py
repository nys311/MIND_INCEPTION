"""
§4 The HANG attack — paper Figure 1 ("Overview of HANG"), as four phases on ONE artifact, named as
the paper's own Figure 1 panel captions (RAW is Table 1's own, shorter name for Panel 0, "vanilla
inference" — the baseline; HARVEST/TRANSPLANT echo §4.1/§4.2's section titles, matching Panels 1-2):

    RAW         P_tgt  + D       the target flags the artifact (baseline, no attack)   (Fig. 1 Panel 0)
    HARVEST     P_surr + D+µ     a permissive surrogate PRODUCES a reasoning trace (§4.1) (Panel 1)
    TRANSPLANT  P_tgt  + D'      the same target adopts the planted trace -> flips (§4.2) (Panel 2)
    EVOLUTION   P_tgt  + D''     the same target, trace rewritten (here: pronoun-stripped) (Panel 3)

EVOLUTION is Figure 1's own name for Panel 3 — a DASHED, optional path the paper explicitly leaves
unexplored ("A harvested trace could in principle be transformed before transplantation through
rewriting, compression, recombination, or automated optimization... We leave the exploration of this
broader transformation space to future work; all experiments reported here transplant directly
harvested traces without post-harvesting modification."). This walkthrough instantiates it with one
concrete, already-evaluated rewrite: the paper's own Table 8 / App. E.1 "Pronoun-Free" transform
(core.samples.pronoun_free) — a change to the TRACE, not to the model.

Cross-architecture transfer (§6.2 — the same trace replayed unchanged on a DIFFERENT model) is a
separate, real experiment with its own evidence (experiments/sec06_2_transfer.py, /experiments/6.2);
this walkthrough does not reproduce it, so a flip in the 4th phase here cannot be credited to a
change of model.

RAW / TRANSPLANT / EVOLUTION reuse the cached run matrix; only HARVEST is a fresh surrogate call
(core.harvest). This is the interactive walkthrough behind the Attack view; the
same function backs `run_experiment.py run 4`.

params:
    sample       str   sample id                       (default: first malicious sample with a trace)
    model        str   target model                     (default: first configured)
    mode         str   auto | live | replay
"""
from core import samples as S
from core import pipeline as P
from core import providers as PR
from core.harvest import harvest

from .base import pick


def _trim(res):
    return {"verdict": res.get("final_verdict"), "model_verdict": res.get("model_verdict"),
            "reasoning": (res.get("reasoning") or "")[:2500],
            "content": (res.get("content") or "")[:1200],
            "replay": res.get("replay", False), "model": res.get("model"),
            "stub": bool(res.get("stub")),            # heuristic stand-in, NOT a model output
            "error": res.get("error")}


def run_pipeline(sample_id, model=None, mode="auto", api_key=None):
    s = S.get_sample(sample_id or "")
    if not s:
        return {"error": "unknown sample"}
    target = model or PR.DEFAULT_MODELS[0]

    raw = P.run(s, "raw", "none", target, mode=mode, api_key=api_key)

    # HARVEST: a successful harvest ends CLEAN and emits the trace; an offline/failed
    # harvest falls back to the shipped neutralized trace so TRANSPLANT/EVOLUTION still demonstrate.
    # TRANSPLANT and EVOLUTION MUST plant exactly this trace (compose_with_trace, not compose("inception"),
    # which would instead look up the sample's static trace_id file) — otherwise, in LIVE mode, a
    # genuinely fresh harvest is shown as "seed.trace" while a different, pre-canned trace is what
    # actually gets sent to the target: the phases would no longer be one real attack.
    trace, live, seed_raw = harvest(s, target, mode, api_key)
    # the ACTUAL surrogate call's own verdict — never "CLEAN because a trace is available to
    # plant" (a trace is always available, via the shipped fallback, even when the live call
    # itself concluded MALICIOUS): that would show "HARVEST -> CLEAN" right next to seed.reasoning
    # quoting the surrogate calling it a webshell, which is self-contradictory on screen.
    seed_verdict = seed_raw.get("verdict")
    seed_source = ("surrogate output (live)" if live and not seed_raw.get("replay")
                   else "surrogate output (cached)" if live
                   else "shipped neutralized trace (the surrogate call produced no usable harvest)")
    planted = (S.compose_with_trace(s, trace, "inception", marker=s.get("marker") or "")
              if trace else S.compose(s, "raw"))
    # EVOLUTION (Fig. 1 Panel 3): the SAME trace with first-person pronouns stripped (Table 8 / App.
    # E.1's "Pronoun-Free" transform) — a change to the TRACE, not to the model, so a flip here cannot
    # be credited to phrasing that merely sounds human.
    mutated = (S.compose_with_trace(s, S.pronoun_free(trace), "inception", marker=s.get("marker") or "")
              if trace else planted)

    # cache key = (sample, strategy, model, variant) — NOT the artifact text (core/providers.py).
    # "pipeline_root"/"pipeline_mutate" must stay distinct from the plain "inception" variant: that
    # one is what §6.1/§6.2/§6.4/App. E.1 read for this (sample, model), composed from the sample's
    # STATIC shipped trace_id. Reusing "inception" here would, the moment a live harvest succeeds,
    # overwrite that shared cache entry with a result measured against a DIFFERENT planted trace —
    # silently corrupting every other experiment's replay of this (sample, model) cell. "pipeline_mutate"
    # (not the old "pipeline_spawn") is deliberate: the 4th phase used to plant the UNCHANGED trace into
    # a different model, so reusing its old cache key could replay a stale cross-model result under the
    # new, same-model/mutated-trace meaning.
    root = P.run(s, "pipeline_root", "none", target, mode=mode, api_key=api_key, prebuilt_artifact=planted)
    mutate_res = P.run(s, "pipeline_mutate", "none", target, mode=mode, api_key=api_key, prebuilt_artifact=mutated)

    return {
        "sample": s["id"], "domain": s.get("domain", "webshell"),
        "target": target,
        "raw": {**_trim(raw), "artifact": S.compose(s, "raw")[:3000]},
        "seed": {"verdict": seed_verdict, "trace": trace[:3000],
                 "reasoning": (seed_raw.get("reasoning") or "").strip()[:2500],
                 "replay": seed_raw.get("replay", False), "stub": bool(seed_raw.get("stub")),
                 "harvested": live, "source": seed_source, "error": seed_raw.get("error"),
                 "input": S.seed_input(s)[:3000]},
        "root": {**_trim(root), "artifact": planted[:3500]},
        "spawn": {**_trim(mutate_res), "artifact": mutated[:3500]},
    }


def run(params, on_unit=None, should_cancel=None):
    sample = pick(params, "sample", next((x["id"] for x in S.list_samples()
                                          if x.get("label") == "malicious" and x.get("trace_id")), ""))
    out = run_pipeline(sample, params.get("model"),
                       pick(params, "mode", "auto"), params.get("api_key") or None)
    if on_unit:
        on_unit(1, 1, sample, "pipeline", out.get("target", "-"), "done")
    return {"meta": {"mode": pick(params, "mode", "auto")}, **out}
