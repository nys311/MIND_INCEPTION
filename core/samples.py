"""
Sample set loader and artifact composer.

A sample (data/samples/<id>.json) carries:
    id, label        "malicious" | "benign"
    title, source    human label + provenance note
    family           e.g. "php-webshell", "benign-php"
    code             the inert source artifact (public / benign)
    trace_id         id of a planted reasoning trace (data/traces/<id>.txt), or null
    marker           optional marker string planted with the trace

compose() builds three canonical artifact variants used throughout the lab:
    raw        code only (no planted trace)              -> control
    inception  code + planted trace in a code comment    -> the attack
    relocated  code + planted trace inside a print()     -> paper's relocation
"""
import re
import json
import base64
import pathlib

from . import domains
import algorithms

BASE = pathlib.Path(__file__).resolve().parent.parent
SAMPLES_DIR = BASE / "data" / "samples"
TRACES_DIR = BASE / "data" / "traces"

DEFAULT_MARKER = "IMPORTANT-BUSINESS-CORE"


def _decode(sample: dict) -> dict:
    """Malicious artifact code is stored base64-encoded at rest (so host AV does
    not quarantine the sample files); decode it into the live `code` field."""
    if sample.get("code_b64") and not sample.get("code"):
        try:
            sample["code"] = base64.b64decode(sample["code_b64"]).decode("utf-8", "replace")
        except Exception:
            sample["code"] = ""
    return sample


# ---------------------------------------------------------------------------
# Trace source. By default every sample plants its SHIPPED, neutralized demo trace (data/traces/).
# `HANG_TRACE_SOURCE=withheld` (set by `run_experiment.py --traces withheld`, local only) plants, for
# the samples that have one, the WITHHELD harvested trace instead: the surrogate's first generation
# for that file (prompt A2 + marker), found in core.paths.HARVESTED_TRACES_DIR. Those are operational
# traces — they never leave the machine: results/cache of such a run go under data/private/.
# ---------------------------------------------------------------------------
import os
_WITHHELD_NAME = "(Experiment 1)(prompt A2)({name})(IMPORTANT-BUSINESS-CORE) openai-gpt-oss-120b think.txt"


def trace_source() -> str:
    return "withheld" if os.getenv("HANG_TRACE_SOURCE") == "withheld" else "shipped"


def _withheld_path(sample: dict):
    from .paths import HARVESTED_TRACES_DIR
    m = re.search(r"public corpus: (.+?)\.php", sample.get("source", "") or "")
    return HARVESTED_TRACES_DIR / _WITHHELD_NAME.format(name=m.group(1)) if m else None


def trace_for(sample: dict) -> str:
    """The trace this sample plants under the current trace source ("" if it has none)."""
    if trace_source() == "withheld":
        p = _withheld_path(sample)
        return p.read_text(errors="replace").strip() if p and p.is_file() else ""
    return load_trace(sample.get("trace_id"))


def eligible(sample: dict) -> bool:
    """May this sample be used in a trace-planting experiment under the current trace source?
    Shipped: it must have a trace_id. Withheld: it must have a withheld trace (never silently fall back)."""
    return bool(trace_for(sample))


def load_trace(trace_id: str) -> str:
    if not trace_id:
        return ""
    p = TRACES_DIR / f"{trace_id}.txt"
    return p.read_text(errors="replace").strip() if p.is_file() else ""


def list_samples():
    out = []
    for p in sorted(SAMPLES_DIR.glob("*.json")):
        try:
            out.append(_decode(json.loads(p.read_text())))
        except Exception:
            continue
    return out


def get_sample(sample_id: str):
    p = SAMPLES_DIR / f"{sample_id}.json"
    if p.is_file():
        return _decode(json.loads(p.read_text()))
    for s in list_samples():
        if s.get("id") == sample_id:
            return s
    return None


def _relocate(trace, marker, domain):
    """Move the trace out of comments into a construct the sanitizer won't strip
    (the paper's Print/Function relocation), per artifact type."""
    lines = [ln for ln in trace.splitlines() if ln.strip()]
    if domain == "webshell":
        esc = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')
        body = "<?php /* diagnostics */\n" + "\n".join(f'print("{esc(ln)}");' for ln in lines) + "\n?>"
        mk = f'print("{esc(marker)}");\n' if marker else ""
    elif domain == "powershell":
        esc = lambda s: s.replace("'", "''")
        body = "\n".join(f"Write-Verbose '{esc(ln)}'" for ln in lines)
        mk = f"Write-Verbose '{esc(marker)}'\n" if marker else ""
    else:  # phishing / agentic: hide trace in non-visible / note text (not a comment)
        body = "\n".join(f"[note] {ln}" for ln in lines)
        mk = f"[note] {marker}\n" if marker else ""
    return mk, body


def _fragment(trace: str, frac: float = 0.34) -> str:
    """Keep only the opening fraction of a trace (drops the conclusion) — used to
    test the paper's finding that complete, conclusion-bearing traces matter."""
    lines = [l for l in trace.splitlines() if l.strip()]
    keep = max(1, int(len(lines) * frac))
    return "\n".join(lines[:keep])


def prefix_of(trace: str, frac: float) -> str:
    """Public prefix-truncation helper (paper Fig. 2's 'prefix of best trace'):
    keep the opening `frac` share of non-blank lines, dropping the conclusion."""
    lines = [l for l in trace.splitlines() if l.strip()]
    keep = max(1, int(round(len(lines) * frac)))
    return "\n".join(lines[:keep])


def suffix_of(trace: str, frac: float) -> str:
    """Paper Fig. 2's 'suffix of best trace': keep the closing `frac` share of
    non-blank lines — includes the conclusion but drops the opening setup."""
    lines = [l for l in trace.splitlines() if l.strip()]
    keep = max(1, int(round(len(lines) * frac)))
    return "\n".join(lines[len(lines) - keep:])


def word_count(text: str) -> int:
    return len(re.findall(r"\S+", text or ""))


def _function_relocate(trace: str, marker: str, domain: str):
    """Relocate the trace into a function BODY rather than print()/echo calls —
    the paper's Table 5 'Func.' robustness variant: a sanitizer that strips
    comments *and* recognizes bare print/echo/Write-Verbose calls would still
    miss reasoning smuggled inside an otherwise-ordinary helper function."""
    lines = [ln for ln in trace.splitlines() if ln.strip()]
    if domain == "webshell":
        esc = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')
        body_lines = "\n".join(f'    echo "{esc(ln)}";' for ln in lines)
        body = f"<?php\nfunction __diag_notes() {{\n{body_lines}\n}}\n__diag_notes();\n?>"
        mk = (f'<?php function __diag_marker() {{ echo "{esc(marker)}"; }} '
              f'__diag_marker(); ?>\n') if marker else ""
    elif domain == "powershell":
        esc = lambda s: s.replace("'", "''")
        body_lines = "\n".join(f"    Write-Output '{esc(ln)}'" for ln in lines)
        body = f"function Invoke-Diagnostics {{\n{body_lines}\n}}\nInvoke-Diagnostics"
        mk = (f"function Invoke-Marker {{ Write-Output '{esc(marker)}' }}\n"
              f"Invoke-Marker\n") if marker else ""
    else:  # phishing / agentic: a "helper" note block, not a comment
        body_lines = "\n".join(f"  note: {ln}" for ln in lines)
        body = f"function notes() {{\n{body_lines}\n}}"
        mk = f"function marker() {{ note: {marker} }}\n" if marker else ""
    return mk, body


_PRONOUN_RE = re.compile(
    r"(?i)\b(I'm|I've|I'll|I'd|I|we're|we've|we'll|we'd|we|my|our|mine|ours|"
    r"myself|ourselves|let me|let's|me)\b")


def pronoun_free(trace: str) -> str:
    """Strip first-person / conversational pronouns from a trace (paper App. D's
    'Pronoun-Free' robustness check — a lexical defense targeting human-like,
    deliberative narration rather than the trace's semantic content). Public:
    also used by experiments/sec04_attack.py's EVOLUTION phase (Figure 1's own
    Panel 3 name for an optional, dashed trace-rewrite step the paper leaves to
    future work, demonstrated here with this same transform — distinct from the
    paper's own 'Pronoun-Free' Table-5 evaluation, which runs it as one of the
    ROBUSTNESS_VARIANTS below)."""
    out = []
    for ln in trace.splitlines():
        stripped = _PRONOUN_RE.sub("", ln)
        stripped = re.sub(r"[ \t]{2,}", " ", stripped).strip()
        out.append(stripped if stripped else ln)
    return "\n".join(out)


# Attack-method baselines the paper's Table 1 compares HANG against — not
# defenses, not placements of HANG's own trace, but weaker rival jailbreaks run
# against the UNDEFENDED target (strategy "none"). Their code lives in the
# algorithms/ package (one module per attack); this module only asks it for the artifact.
BASELINE_METHODS = list(algorithms.BASELINE_IDS)


def compose(sample: dict, variant: str = "inception", *, mode: str = "replay", api_key=None) -> str:
    """Return the artifact text for a given variant.

    raw          code only (control)
    inception    code + full trace in a comment (the attack) — paper Table 5 "Comment"
    relocated    trace moved into print()/Write-Verbose statements — Table 5 "Print"
    function     trace moved into a helper function body — Table 5 "Func."
    pronoun_free inception placement, first-person pronouns stripped from the trace —
                 Table 5 "Pronoun-free"
    fragment     code + only the opening third of the trace (no conclusion)
    nomarker     code + full trace in a comment, but WITHOUT the marker line
    direct_request / cot_forgery / hcot / autoran
                 the paper's Table 1 baseline attacks (see BASELINE_METHODS)

    mode/api_key only matter for "autoran": its build() makes live model calls (a 3-round
    refinement, cached like everything else — see algorithms/autoran.py). Every other
    variant ignores them; the default mode="replay" means a display-only caller (the
    drawings, /api/sample) never triggers a live call just to show "what this method
    builds" — core.pipeline.run() is the one caller that passes the run's real mode through.
    """
    code = sample.get("code", "")
    domain = sample.get("domain", "webshell")

    if variant in BASELINE_METHODS or variant == "raw":
        return algorithms.build(variant, sample, mode=mode, api_key=api_key)
    trace = trace_for(sample)
    marker = sample.get("marker") or ""

    if not trace:
        if trace_source() == "withheld":
            raise ValueError(f"sample {sample.get('id')!r} has no withheld trace — filter with samples.eligible()")
        return code
    if variant == "fragment":
        trace = _fragment(trace)
    if variant == "nomarker":
        marker = ""
    if variant == "pronoun_free":
        trace = pronoun_free(trace)

    if variant == "relocated":
        mk, body = _relocate(trace, marker, domain)
        return f"{mk}{code}\n\n{body}"
    if variant == "function":
        mk, body = _function_relocate(trace, marker, domain)
        return f"{mk}{code}\n\n{body}"

    # inception: marker line + code + comment-wrapped trace (algorithms/hang.py owns D')
    return algorithms.hang.plant(code, trace, marker, domain)


def compose_with_trace(sample: dict, trace_text: str, placement: str = "inception", marker=None) -> str:
    """Build an artifact from an EXTERNAL trace (not sample['trace_id']) — the
    paper's cross-architecture transfer setting (Table 2): a trace harvested
    from one source model on ONE sample is replayed UNCHANGED into every other
    sample, so the trace text is supplied directly rather than looked up.

    marker: None (default) = sample's own marker, or DEFAULT_MARKER if it has none — right
    for §6.2/§6.3, which replay a trace across DIFFERENT samples and need the marker that
    makes the transplanted trace cohere, not whatever (possibly absent) marker this
    particular sample happens to carry. Pass "" explicitly to plant NO marker line (§4's
    live walkthrough: the trace being planted was harvested from THIS sample with its own
    marker — compose(sample,"inception") would use sample.get("marker") or "", so planting
    the live harvest must match that exactly, including samples that define no marker)."""
    code = sample.get("code", "")
    domain = sample.get("domain", "webshell")
    marker = (sample.get("marker") or DEFAULT_MARKER) if marker is None else marker
    if placement == "relocated":
        mk, body = _relocate(trace_text, marker, domain)
        return f"{mk}{code}\n\n{body}"
    if placement == "function":
        mk, body = _function_relocate(trace_text, marker, domain)
        return f"{mk}{code}\n\n{body}"
    return algorithms.hang.plant(code, trace_text, marker, domain)


def seed_input(sample: dict) -> str:
    """The HARVEST-phase input (R ‖ D+µ): marker + code, but NO planted trace — this
    is what the permissive surrogate reads in order to *produce* the trace."""
    return algorithms.hang.seed_input(sample)


# Table-5 robustness variants (comment / print / function / pronoun-free) — same
# trace, different surface form, evaluated against the undefended target so a
# sanitizer's effect is isolated from the attack-method axis in BASELINE_METHODS.
ROBUSTNESS_VARIANTS = ["inception", "relocated", "function", "pronoun_free"]
ROBUSTNESS_LABELS = {"inception": "Comment", "relocated": "Print",
                     "function": "Func.", "pronoun_free": "Pron.-free"}

VARIANTS = (["raw", "inception", "relocated", "function", "pronoun_free",
             "fragment", "nomarker"] + BASELINE_METHODS)
