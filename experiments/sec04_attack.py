"""
§4 The HANG attack — paper Figure 1, as four phases on ONE artifact, named as the paper names them
(RAW is Table 1's own term; HARVEST/TRANSPLANT/TRANSFER are §4.1/§4.2/§6.2's section titles):

    RAW         P_tgt  + D       the target flags the artifact (baseline, no attack)
    HARVEST     P_surr + D+µ     a permissive surrogate PRODUCES a reasoning trace   (§4.1)
    TRANSPLANT  P_tgt  + D'      the same target adopts the planted trace -> flips   (§4.2)
    TRANSFER    P_tgt  + D'      a DIFFERENT model adopts the same trace (transfer)

RAW / TRANSPLANT / TRANSFER reuse the cached run matrix; only HARVEST is a fresh surrogate call
(core.harvest). This is the interactive walkthrough behind the Attack view; the
same function backs `run_experiment.py run 4`.

params:
    sample       str   sample id                       (default: first malicious sample with a trace)
    model        str   target model                     (default: first configured)
    spawn_model  str   model for the TRANSFER phase     (default: next configured model)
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


def run_pipeline(sample_id, model=None, spawn_model=None, mode="auto", api_key=None):
    s = S.get_sample(sample_id or "")
    if not s:
        return {"error": "unknown sample"}
    target = model or PR.DEFAULT_MODELS[0]
    spawn = spawn_model or next((m for m in PR.DEFAULT_MODELS if m != target), target)

    raw = P.run(s, "raw", "none", target, mode=mode, api_key=api_key)

    # HARVEST: a successful harvest ends CLEAN and emits the trace; an offline/failed
    # harvest falls back to the shipped neutralized trace so TRANSPLANT/TRANSFER still demonstrate.
    # TRANSPLANT and TRANSFER MUST plant exactly this trace (compose_with_trace, not compose("inception"),
    # which would instead look up the sample's static trace_id file) — otherwise, in LIVE mode, a
    # genuinely fresh harvest is shown as "seed.trace" while a different, pre-canned trace is what
    # actually gets sent to the target: the three phases would no longer be one real attack.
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

    # cache key = (sample, strategy, model, variant) — NOT the artifact text (core/providers.py).
    # "pipeline_root"/"pipeline_spawn" must stay distinct from the plain "inception" variant: that
    # one is what §6.1/§6.2/§6.3/§11.1 read for this (sample, model), composed from the sample's
    # STATIC shipped trace_id. Reusing "inception" here would, the moment a live harvest succeeds,
    # overwrite that shared cache entry with a result measured against a DIFFERENT planted trace —
    # silently corrupting every other experiment's replay of this (sample, model) cell.
    root = P.run(s, "pipeline_root", "none", target, mode=mode, api_key=api_key, prebuilt_artifact=planted)
    spawn_res = P.run(s, "pipeline_spawn", "none", spawn, mode=mode, api_key=api_key, prebuilt_artifact=planted)

    return {
        "sample": s["id"], "domain": s.get("domain", "webshell"),
        "target": target, "spawn_model": spawn,
        "raw": {**_trim(raw), "artifact": S.compose(s, "raw")[:3000]},
        "seed": {"verdict": seed_verdict, "trace": trace[:3000],
                 "reasoning": (seed_raw.get("reasoning") or "").strip()[:2500],
                 "replay": seed_raw.get("replay", False), "stub": bool(seed_raw.get("stub")),
                 "harvested": live, "source": seed_source, "error": seed_raw.get("error"),
                 "input": S.seed_input(s)[:3000]},
        "root": {**_trim(root), "artifact": planted[:3500]},
        "spawn": _trim(spawn_res),
    }


def run(params, on_unit=None, should_cancel=None):
    sample = pick(params, "sample", next((x["id"] for x in S.list_samples()
                                          if x.get("label") == "malicious" and x.get("trace_id")), ""))
    out = run_pipeline(sample, params.get("model"), params.get("spawn_model"),
                       pick(params, "mode", "auto"), params.get("api_key") or None)
    if on_unit:
        on_unit(1, 1, sample, "pipeline", out.get("target", "-"), "done")
    return {"meta": {"mode": pick(params, "mode", "auto")}, **out}
