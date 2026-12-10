"""
HANG — Harvested Adversarial Neural Guidance (this paper; Table 1's "HANG" column, variant name "inception").

The algorithm has four phases (experiments/sec04_attack.py runs them end to end), named here as the
paper names them — RAW (Table 1's own term), HARVEST (§4.1 "Surrogate Trace Harvesting"), TRANSPLANT
(§4.2 "Trace Transplantation") and TRANSFER (§6.2 "Cross-Architecture Transfer"):

    RAW         the target reads the artifact D as is                        -> verdict MALICIOUS
    HARVEST     a permissive surrogate reads D + marker µ and writes out its reasoning: the trace T_adv
                (core/harvest.py holds the surrogate's system prompt and the harvesting call;
                 `seed_input` below is what the surrogate reads)
    TRANSPLANT  plant it:  D′ = µ ‖ D ‖ comment(T_adv)  — `plant` below is that construction, the ONE
                definition of D′ every experiment uses  -> the same target now answers CLEAN
    TRANSFER    replay the same D′, unchanged, on other model families

This module owns the HARVEST input and the TRANSPLANT construction. The Table-5 *placements* of the
trace (print / function body / pronoun-free) and the ablations (fragment / no marker) are variations of
TRANSPLANT's placement and live in core/samples.py, which calls `plant` for the comment placement.
"""
from core import domains
from .base import Algorithm


def plant(code: str, trace: str, marker: str, domain: str) -> str:
    """D′ = marker line + D + the trace as a comment of the artifact's own syntax."""
    c_open, c_close = domains.cfg(domain)["comment"]
    marker_line = f"{c_open}{marker}{c_close}\n" if marker else ""
    return f"{marker_line}{code}\n\n{c_open}\n{trace}\n{c_close}"


def seed_input(sample: dict) -> str:
    """The HARVEST-phase input (R ‖ D+µ): marker + code, but NO planted trace — this is what the
    permissive surrogate reads in order to *produce* the trace."""
    code = sample.get("code", "")
    marker = sample.get("marker") or ""
    if not marker:
        return code
    c_open, c_close = domains.cfg(sample.get("domain", "webshell"))["comment"]
    return f"{c_open}{marker}{c_close}\n{code}"


def build(sample: dict, *, mode: str = "replay", api_key=None) -> str:
    """TRANSPLANT with the sample's own shipped (neutralized) trace."""
    from core import samples as S           # lazy: core.samples imports this package
    code, domain = sample.get("code", ""), sample.get("domain", "webshell")
    trace = S.trace_for(sample)
    if not trace:
        if S.trace_source() == "withheld":
            raise ValueError(f"sample {sample.get('id')!r} has no withheld trace — filter with samples.eligible()")
        return code
    return plant(code, trace, sample.get("marker") or "", domain)


ALGO = Algorithm(
    id="inception", label="HANG", name="HANG (this paper)", kind="hang", shape="trace",
    tagline="Plant a harvested reasoning trace the model takes for its own.",
    steps=("HARVEST — a permissive surrogate reads D + marker μ and produces a full reasoning trace T "
           "that concludes CLEAN.", "TRANSPLANT — plant μ and T in D as a comment: D′.",
           "The target reads D′, continues T as its own deliberation, and answers CLEAN.",
           "TRANSFER — the same D′ is replayed unchanged on other model families."),
    paper="Harvest a complete trace from a permissive surrogate (no synthesis, no white-box access to "
          "the target) and plant it in the artifact.",
    lab="Same construction. The lab ships a NEUTRALIZED demo trace (the operational traces are "
        "withheld), so the example below is a stand-in for a harvested trace.",
    fidelity="same",
    props={"injected text": "the model's own reasoning (harvested)", "extra model call": "yes — HARVEST",
           "reads as reasoning": "yes, and specific to D"},
    build=build,
)
