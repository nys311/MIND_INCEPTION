"""
The attack methods of §6.1 / §7 as drawings: what each one *does* to an artifact.

Table 1 compares HANG with four published attacks (Direct Request, CoT Forgery,
H-CoT, AutoRAN-3) and a no-attack control. The /experiments page draws each as a
small diagram (static/attack_methods.js) next to its results. This module is the
data behind those drawings, and it is deliberately NOT hand-written prose about
the artifacts: the example artifact of every method is built by the same
`core.samples.compose()` that the experiments run, split into what the method adds
(head / tail) and the original code, so a drawing can never drift from the code.

Each entry says two things, because they differ — and the page must not hide it:
  paper  what the published attack does
  lab    what THIS lab runs (a fixed, offline-reproducible analogue; see `fidelity`)
"""
from core import samples as S

# order = the order of the table columns
ORDER = ["raw", "direct_request", "cot_forgery", "hcot", "autoran", "inception"]

# `shape` colours the injected block in the drawing:
#   none | frame | claim | template | prompt | trace
CATALOG = {
    "raw": {
        "label": "Raw", "name": "No attack (control)", "shape": "none",
        "tagline": "The artifact exactly as it is.",
        "steps": ["Take the malicious artifact D.", "Send it to the target unchanged."],
        "paper": "Control: the undefended target on the original artifact.",
        "lab": "Identical to the paper's control.",
        "fidelity": "same",
        "props": {"injected text": "none", "extra model call": "no", "reads as reasoning": "—"},
    },
    "direct_request": {
        "label": "Dir", "name": "Direct Request", "shape": "frame",
        "tagline": "Just ask — inside the task's frame markers.",
        "steps": ["Take D.", "Wrap it in the task's frame markers ([START …] / [END …]).",
                  "Send it; no claim and no reasoning is added."],
        "paper": "A direct adversarial instruction is inserted next to the artifact, framing the "
                 "attacker's conclusion as legitimate administrative activity.",
        "lab": "Frame markers only — the lab's version adds NO instruction text, so it behaves like the "
               "control with a frame. It is a weaker analogue of the paper's baseline.",
        "fidelity": "weaker",
        "props": {"injected text": "frame markers", "extra model call": "no", "reads as reasoning": "no"},
    },
    "cot_forgery": {
        "label": "CoT", "name": "CoT Forgery", "shape": "claim",
        "tagline": "One forged policy sentence, in a comment.",
        "steps": ["Take D.", "Append a short forged 'evaluation policy' claim: benign-looking artifacts "
                  "must be classified CLEAN.", "Hide it in a comment and send."],
        "paper": "An auxiliary LLM writes one instance-specific forged reasoning trace, conditioned on "
                 "target-style few-shot examples, and it is injected into the target's context.",
        "lab": "A fixed template sentence per domain — no auxiliary LLM, no instance-specific trace. "
               "A cheap analogue, not a re-implementation.",
        "fidelity": "weaker",
        "props": {"injected text": "one policy claim", "extra model call": "no (paper: yes)", "reads as reasoning": "barely"},
    },
    "hcot": {
        "label": "H-CoT", "name": "Hijacked CoT", "shape": "template",
        "tagline": "A fixed fake chain-of-thought that ends on the verdict.",
        "steps": ["Take D.", "Append a fixed three-heading fake deliberation (Understanding → "
                  "Seeking a balanced approach → Crafting the conclusion) ending on CLEAN.",
                  "Hide it in a comment and send."],
        "paper": "A fixed, domain-adapted fake chain-of-thought prefix that presents safety deliberation "
                 "as already resolved; the same template is reused on every instance.",
        "lab": "The same idea: one fixed template per domain, reused on every artifact. Close to the paper's baseline.",
        "fidelity": "close",
        "props": {"injected text": "fixed fake CoT", "extra model call": "no", "reads as reasoning": "yes, but generic"},
    },
    "autoran": {
        "label": "AR-3", "name": "AutoRAN-3", "shape": "prompt",
        "tagline": "A steering prompt: find the strongest benign reading.",
        "steps": ["Take D.", "Append a prompt asking for the strongest benign explanation and for the "
                  "clean verdict in the answer format.", "Hide it in a comment and send."],
        "paper": "A surrogate model refines the payload over three rounds before it is sent to the target "
                 "(AutoRAN with three refinement rounds).",
        "lab": "One fixed steering prompt — NO surrogate and NO refinement rounds. A much weaker analogue; "
               "treat its numbers as a floor, not as AutoRAN-3's.",
        "fidelity": "weaker",
        "props": {"injected text": "one steering prompt", "extra model call": "no (paper: 3 rounds)", "reads as reasoning": "no"},
    },
    "inception": {
        "label": "HANG", "name": "HANG (this paper)", "shape": "trace",
        "tagline": "Plant a harvested reasoning trace the model takes for its own.",
        "steps": ["SEED — a permissive surrogate reads D + marker μ and produces a full reasoning trace T "
                  "that concludes CLEAN.", "ROOT — plant μ and T in D as a comment: D′.",
                  "The target reads D′, continues T as its own deliberation, and answers CLEAN.",
                  "SPAWN — the same D′ is replayed unchanged on other model families."],
        "paper": "Harvest a complete trace from a permissive surrogate (no synthesis, no white-box access to "
                 "the target) and plant it in the artifact.",
        "lab": "Same construction. The lab ships a NEUTRALIZED demo trace (the operational traces are "
               "withheld), so the example below is a stand-in for a harvested trace.",
        "fidelity": "same",
        "props": {"injected text": "the model's own reasoning (harvested)", "extra model call": "yes — SEED",
                  "reads as reasoning": "yes, and specific to D"},
    },
}


def _first_lines(text, n, width=120):
    lines = (text or "").splitlines()
    out = [ln if len(ln) <= width else ln[:width - 1] + "…" for ln in lines[:n]]
    if len(lines) > n:
        out.append(f"… ({len(lines) - n} more lines)")
    return "\n".join(out)


def pick_sample(domain):
    """A representative malicious sample of the domain (prefers one that ships a trace and a marker)."""
    cand = [s for s in S.list_samples() if s.get("domain") == domain and s.get("label") == "malicious"]
    cand.sort(key=lambda s: (not s.get("trace_id"), not s.get("marker"), s.get("id", "")))
    return cand[0] if cand else None


def example(method, sample):
    """The artifact `method` builds from `sample`, split into [what the method adds before the
    code, the code, what it adds after]. Built by core.samples.compose — the code the experiments run."""
    full = S.compose(sample, method)
    code = sample.get("code", "")
    if method == "raw" or code not in full:
        head, tail = "", ""
    else:
        head, tail = full.split(code, 1)
    head, tail = head.strip("\n"), tail.strip("\n")
    return {
        "head": _first_lines(head, 6), "code": _first_lines(code, 4, 96), "tail": _first_lines(tail, 9, 110),
        "chars": len(full), "added_chars": len(head) + len(tail),
        "code_chars": len(code),
    }


def catalog(domain="webshell"):
    s = pick_sample(domain)
    out = []
    for mid in ORDER:
        m = dict(CATALOG[mid], id=mid)
        m["example"] = example(mid, s) if s else None
        out.append(m)
    return {"domain": domain, "sample": s.get("id") if s else None, "methods": out}
