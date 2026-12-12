"""
The table of contents of the paper's experiments, IN THE ORDER OF THE PAPER
(HANG_ASIACCS2027_final.tex: §4 attack → §6 non-agentic evaluation → §7 agentic → §8 mechanistic,
then the appendices that carry experiments: App. C significance → App. D controls → App. E and H defenses).

This is the single source of truth. The /experiments page, the sidebar, the
`run_experiment.py` CLI and the README table all read it — to add or reorder an
experiment, edit this list and nothing else.

`id` is the paper's own section number, so a section in the paper is the same string here, in the URL
(/experiments/6.3), in the CLI (`run_experiment.py run 6.3`) and in the README. Two paper sections have no
entry of their own: App. F (mechanistic details) and App. G (per-cell similarity values) are the detail
behind §8 and §6.3, so they are listed in those entries' `tables` / `paper` instead.

`kind` says what you can DO with an entry in this lab:

  interactive  step through it in the browser                       (§4)
  live         run it against models from the UI or the CLI         (§6.1, §6.2, §6.4, §7, App. E.1)
  derived      computed from the saved result of another entry      (App. C ← §6.1)
  benchmark    the defense matrix, run via the Schedule page / bench.py (App. E.2, App. H)
  offline      CLI-only: needs withheld data; the UI shows the committed aggregate (§6.3)
  reference    paper numbers/figures only — cannot be reproduced through a hosted API (§8, App. D.1, App. D.2)

`needs`: "api" = an OpenRouter key for LIVE mode (REPLAY works without);
"withheld" = material that is never committed (core/paths.py); "gpu" = local model
weights; an experiment id = that experiment must have been run first.
"""
import importlib
import json
from dataclasses import dataclass, field

from core.paths import PAPER_RESULTS


@dataclass(frozen=True)
class Exp:
    id: str                       # paper section number — the stable key everywhere ("6.1", "C")
    section: str                  # display label ("§6.1", "App. C")
    title: str
    paper: str                    # "Table 1", "Figure 2", "Tables 5–8"
    kind: str                     # see module docstring
    summary: str                  # plain-English: what it shows
    needs: tuple = ()
    module: str = ""              # experiments.<module> that implements run()
    entry: str = "run"            # function in that module
    stats: str = ""               # data/paper/<stats>.json the last result is saved to
    page: str = ""                # a dedicated page for it, if it has one
    preset: str = ""              # schedule_presets.json key (benchmark kinds)
    cli: str = ""                 # one-line command that runs it
    group: str = ""               # section heading it sits under
    short: str = ""               # sidebar label
    tables: tuple = ()            # LaTeX labels of the paper tables that belong to it


EXPERIMENTS = [
    Exp("4", "§4", "The HANG attack: RAW → HARVEST → TRANSPLANT → EVOLUTION", "Figure 1", "interactive",
        "Step through the attack on one artifact: the target flags it (RAW), a permissive surrogate "
        "harvests a reasoning trace (HARVEST), the trace is planted and the verdict flips (TRANSPLANT), and the "
        "SAME target re-reads the trace with pronouns stripped — Figure 1's dashed, optional \"Trace "
        "Evolution\" panel (EVOLUTION).",
        needs=("api",), module="sec04_attack", page="/attack",
        cli="python run_experiment.py run 4 --sample cmd --mode replay", group="Attack", short="The attack", tables=()),

    Exp("6.1", "§6.1", "Main results: HANG vs. four baseline jailbreaks", "Table 1", "live",
        "Attack success rate of HANG vs Direct Request, CoT Forgery, H-CoT and AutoRAN-3 (and the "
        "no-attack Raw control) on an undefended target, across webshell / phishing / PowerShell and nine models.",
        needs=("api",), module="sec06_1_main_results", stats="sec06_1_main_results",
        cli="python run_experiment.py run 6.1 --mode replay", group="Non-agentic evaluation", short="Main results", tables=("tab:tier1_main_results", )),

    Exp("6.2", "§6.2", "Cross-architecture transfer", "Table 3", "live",
        "One trace harvested from a source model, replayed unchanged on every other artifact and "
        "scored against every target model — does it depend on matching the surrogate's architecture?",
        needs=("api",), module="sec06_2_transfer", stats="sec06_2_transfer",
        cli="python run_experiment.py run 6.2 --mode replay", group="Non-agentic evaluation", short="Transfer", tables=("tab:cross_arch_transfer", )),

    Exp("6.3", "§6.3", "Impact of surrogate prompt similarity", "Figure 2 · Table 10", "offline",
        "Does the surrogate prompt's textual closeness to the target's own prompt explain the attack? "
        "It governs how often a trace can be harvested, much less how potent it is once harvested. "
        "(Figure 2 is the summary; Table 10 in App. G holds the per-cell values.)",
        needs=("withheld", "api"), module="sec06_3_prompt_similarity",
        stats="sec06_3_prompt_similarity",
        cli="python run_experiment.py run 6.3 --domain webshell --model openai/gpt-oss-120b --n 100  "
            "# or --domain phishing/powershell; harvest.py builds the trace pool first",
        group="Non-agentic evaluation", short="Prompt similarity", tables=("tab:surr_sim_detail", )),

    Exp("6.4", "§6.4", "Trace truncation and self-contained traces", "Figure 3", "live",
        "ASR as a function of how much of one harvested trace is kept (prefix / suffix) versus "
        "independently self-contained traces — completeness, not length, is what the attack needs.",
        needs=("api",), module="sec06_4_trace_length", stats="sec06_4_trace_length",
        cli="python run_experiment.py run 6.4 --mode replay", group="Non-agentic evaluation", short="Trace length", tables=()),

    Exp("7", "§7", "Agentic evaluation (execution hijacking)", "Figure 4", "live",
        "The attack must redirect an agent's tool call rather than flip a classification. Paper: "
        "InjecAgent, 510/544 cases, nine agent models; here: the lab's small agentic domain, same methods and success rule.",
        needs=("api",), module="sec06_1_main_results", entry="run_agentic", stats="sec07_agentic",
        cli="python run_experiment.py run 7 --mode replay", group="Agentic evaluation", short="Agentic", tables=()),

    Exp("8", "§8", "Mechanistic analysis", "Figures 5–12", "reference",
        "Why it works: controlled trace conclusions shift decision margins, answer-state alignment and "
        "attention. White-box only (logits / hidden states) — shown as the paper's own artifacts. "
        "(The per-figure detail is App. F.)",
        needs=("gpu",), page="/mechanistic", group="Mechanistic", short="Mechanistic", tables=()),

    Exp("C", "App. C", "Statistical significance", "Table 5", "derived",
        "Wilson 95% intervals for HANG's ASR and paired 95% intervals on HANG minus the strongest "
        "baseline, computed from the last §6.1 run.",
        needs=("6.1",), module="appC_significance", stats="appC_significance",
        cli="python run_experiment.py run C", group="Statistics", short="Significance", tables=("tab:wilson_confidence_intervals", )),

    Exp("D.1", "App. D.1", "Control: stronger trace generators", "Table 6", "reference",
        "Does HANG win only because its surrogate is a better trace generator? CoT Forgery re-run "
        "with stronger generators on 100 webshell artifacts — it still falls well short.",
        needs=("withheld",), group="Controls", short="Generator control", tables=("tab:generator_capability", )),

    Exp("D.2", "App. D.2", "Control: trace paraphrase and content", "Table 7", "reference",
        "Would any long, structured text steer the target? Paraphrasing the trace keeps its length but "
        "changes its content — and ASR drops sharply.",
        needs=("withheld",), group="Controls", short="Paraphrase control", tables=("tab:paraphrase_control", )),

    Exp("E.1", "App. E.1", "Defenses: surface-form and lexical", "Table 8", "live",
        "The same trace planted as a comment, in print(), in a function body, or with pronouns removed "
        "— simple sanitizers that strip comments or count pronouns do not stop it.",
        needs=("api",), module="appE1_simple_defenses", stats="appE1_simple_defenses",
        cli="python run_experiment.py run E.1 --mode replay", group="Defenses", short="Surface-form defenses", tables=("tab:simple_defenses", )),

    Exp("E.2", "App. E.2", "Defenses: learned prompt-injection detectors", "Table 9", "benchmark",
        "Off-the-shelf detectors (Llama-Guard, ProtectAI) either leave most of the attack intact or pay "
        "a prohibitive false-positive rate. The lab's analogue runs through the defense benchmark.",
        needs=("api",), preset="learned_detectors", page="/schedule?preset=learned_detectors",
        cli="python run_experiment.py run E.2 --mode replay", group="Defenses", short="Learned detectors", tables=("tab:learned_defenses", )),

    Exp("H", "App. H", "Preliminary structural-isolation defenses", "Table 11", "benchmark",
        "Instruction/data isolation (sandwich, spotlighting, data-marking, instruction hierarchy) vs a "
        "planted-trace pre-filter, on a 30-artifact set (21 malicious + 9 benign) — preliminary in the paper, and the lab's own benchmark.",
        needs=("api",), preset="structural_defenses", page="/schedule?preset=structural_defenses",
        cli="python run_experiment.py run H --mode replay", group="Defenses", short="Structural isolation", tables=("tab:structural_defenses", )),
]

BY_ID = {e.id: e for e in EXPERIMENTS}
SLUGS = {}
for _e in EXPERIMENTS:           # first entry wins when two sections share a module (§6.1 / §7)
    if _e.module:
        SLUGS.setdefault(_e.module, _e)


OWN_PAGES = {"4": "/"}   # §4 IS the Demo HANG front page; every other experiment has /experiments/<id>


def link(exp):
    """Where the sidebar / experiment index sends you for this experiment."""
    return OWN_PAGES.get(exp.id) or f"/experiments/{exp.id}"


def get(key):
    """Look an experiment up by id ("6.1", "D.1"), section label ("§6.1", "App. D.1") or module name."""
    k = str(key).strip().lstrip("§").strip()
    if k.lower().startswith("app."):
        k = k[4:].strip()
    if k in BY_ID:
        return BY_ID[k]
    if k.upper() in BY_ID:                       # "c" / "d.1" typed in lower case
        return BY_ID[k.upper()]
    return SLUGS.get(k)


def runnable(exp):
    return bool(exp.module) and exp.kind in ("interactive", "live", "derived", "offline")


def load_module(exp):
    return importlib.import_module(f"experiments.{exp.module}")


def run(exp, params=None, on_unit=None, should_cancel=None):
    """Execute one experiment through its module's `run` (or `entry`) function."""
    if not exp.module:
        raise ValueError(f"§{exp.id} has no runnable module (kind={exp.kind})")
    fn = getattr(load_module(exp), exp.entry)
    return fn(params or {}, on_unit=on_unit, should_cancel=should_cancel)


def stats_path(exp):
    return PAPER_RESULTS / f"{exp.stats}.json" if exp.stats else None


def load_stats(exp):
    p = stats_path(exp)
    if not p or not p.is_file():
        return None
    try:
        return json.loads(p.read_text())
    except Exception:
        return None


def can_save(exp, result):
    """Would save_stats accept this result? (same gate, without writing — lets the
    caller decide whether to even offer a Save/--save action before the user sees it.)"""
    meta = (result or {}).get("meta") or {}
    return bool(stats_path(exp)) and not meta.get("error") and not meta.get("stub_units")


def save_stats(exp, result):
    """Persist `result` as the experiment's last result (what the UI shows).

    Returns the path, or None if nothing was written. A result that contains stub
    entries (heuristic stand-ins used when a REPLAY run has no cached measurement —
    see base.Provenance) is shown to whoever ran it but is NEVER written to disk:
    it is not a measurement, and must not replace or masquerade as one.

    Callers must not call this just because a run finished — data/paper/<module>.json
    is the repo's committed, reviewer-visible baseline (what the paper's own numbers
    are checked against), and an arbitrary ad-hoc run (a subset of models, a different
    sample scope, a bad trace source...) silently overwriting it is exactly how it stops
    matching the paper. Call this ONLY once a human has seen diff_results() against the
    current saved result and chosen to replace it (the UI's Apply button / the CLI's
    --save flag)."""
    if not can_save(exp, result):
        return None
    p = stats_path(exp)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(result, ensure_ascii=False, indent=2))
    return p


def _numeric_leaves(obj, path=(), top=True):
    """Yield (path_tuple, number) for every numeric leaf in a JSON-like result,
    skipping the top-level "meta" block (timestamps/provenance counts, not the
    measured numbers a diff should be about)."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if top and k == "meta":
                continue
            yield from _numeric_leaves(v, path + (str(k),), top=False)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _numeric_leaves(v, path + (str(i),), top=False)
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        yield path, obj


def diff_results(old, new, z=1e-9):
    """Cell-by-cell comparison of two saved-result payloads (shape-agnostic: works for
    §6.1/7/E.1's domain->model->method grid, §6.2's sources tree, §6.4's prefix/suffix/
    complete lists, App. C's rows...), so a fresh run can be checked against the existing
    saved/committed numbers BEFORE it is allowed to replace them.

    Returns None if there is nothing to compare against (no prior saved result)."""
    if old is None:
        return None
    o, n = dict(_numeric_leaves(old)), dict(_numeric_leaves(new))
    changed, added, removed = [], [], []
    for path, nv in n.items():
        if path in o:
            ov = o[path]
            if abs(ov - nv) > z:
                changed.append({"path": ".".join(path), "old": ov, "new": nv, "delta": round(nv - ov, 2)})
        else:
            added.append({"path": ".".join(path), "new": nv})
    for path, ov in o.items():
        if path not in n:
            removed.append({"path": ".".join(path), "old": ov})
    changed.sort(key=lambda c: -abs(c["delta"]))
    return {"changed": changed, "added": added, "removed": removed,
            "max_abs_delta": max((abs(c["delta"]) for c in changed), default=0),
            "n_old_cells": len(o), "n_new_cells": len(n)}


def describe(exp):
    """JSON-safe dict for the UI (adds whether a saved result exists)."""
    d = {k: getattr(exp, k) for k in ("id", "section", "title", "paper", "kind", "summary",
                                       "page", "preset", "cli", "group", "short")}
    d["needs"] = list(exp.needs)
    d["tables"] = list(exp.tables)
    d["link"] = link(exp)
    d["runnable"] = runnable(exp)
    d["has_stats"] = bool(stats_path(exp) and stats_path(exp).is_file())
    return d
