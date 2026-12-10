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
Both are declared next to the code that builds the artifact, in algorithms/<method>.py.
"""
import algorithms
from core import samples as S

# order = the order of the table columns
ORDER = list(algorithms.ORDER)

# What each method is — label, shape, steps, paper-vs-lab, fidelity, props — is declared by the
# method's own module in algorithms/. `shape` colours the injected block in the drawing:
#   none | frame | claim | template | prompt | trace
CATALOG = {a.id: {k: v for k, v in a.meta().items() if k != "kind"} for a in algorithms.ALGORITHMS}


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


def catalog(domain="webshell", sample=None):
    """Every method + its example artifact. `sample` (a sample dict) overrides the representative one,
    so a page can draw the methods on the very file the visitor picked."""
    s = sample or pick_sample(domain)
    if sample:
        domain = sample.get("domain", domain)
    out = []
    for mid in ORDER:
        m = dict(CATALOG[mid], id=mid)
        try:
            m["example"] = example(mid, s) if s else None
        except ValueError:            # e.g. HANG on a sample whose trace is withheld: nothing to draw
            m["example"] = None
        out.append(m)
    return {"domain": domain, "sample": s.get("id") if s else None, "methods": out}
