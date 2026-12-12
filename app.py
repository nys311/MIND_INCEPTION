"""
HANG Defense Lab — Flask backend.

The sidebar follows the paper (HANG_ASIACCS2027_final.tex); the code does too:

  /attack ........... §4  the attack, step by step         (experiments/sec04_attack.py)
  /experiments ...... §6–§8, App. C–E, H  every table & figure, in paper order,
                      each with the paper's numbers, a Run button and the CLI command
                      (experiments/registry.py is the table of contents)
  /mechanistic ...... §8 mechanistic analysis (paper artifacts; needs GPU, reference only)
  /recorded ......... what the paper's code release actually recorded (ASR per run, mechanism cohort, InjecAgent)
  /lab /benchmark /defense /schedule   the defense lab behind App. E / App. H
  /demo /models ..... end-to-end use cases, model & API-key settings

API groups
  /algorithms ....... the attack algorithms side by side; /algorithms/<id> one baseline (algorithms/ package)
  /api/paper/...     list / run / saved result of the paper-ordered experiments
  /api/jobs/<id>     progress + cancel for any background job
  /api/pipeline /api/phase /api/run /api/benchmark   interactive Attack / Defense Lab / Benchmark
  /api/presets /api/runs                              Schedule queue (core/runqueue.py)

Execution is live-API-with-replay: every run is cached by (sample, strategy,
model), so a captured matrix replays instantly even with no network. A REPLAY run
with no cached entry falls back to a heuristic stub, which every result counts and
flags (experiments/base.Provenance) — a stub is never a measurement.
"""
import os
import json
import pathlib

from flask import Flask, request, jsonify, render_template, send_from_directory, redirect

import bench
from core import samples as S
from core import defenses as D
from core import pipeline as P
from core import metrics as M
from core import providers as PR
from core import runqueue as RQ
from core import jobs as JB
from core.harvest import surrogate_system
from core.paths import PAPER_RESULTS, DATA, RECORDED
from experiments import registry as R
from experiments import guide as G
from experiments import sec04_attack
from experiments import sec06_1_main_results as E61
from experiments import sec06_2_transfer as E62
from experiments import appE1_simple_defenses as EE1
from experiments import methods as EM
import algorithms

app = Flask(__name__)
BASE = pathlib.Path(__file__).resolve().parent
REFERENCE_FILE = DATA / "reference" / "paper_tables.json"
RQ.resume_incomplete()  # a run left "running" by a prior process can't continue it


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------
@app.context_processor
def inject_nav():
    """Sidebar data for every page: the paper-ordered experiments (grouped)."""
    groups, order = {}, []
    for e in R.EXPERIMENTS:
        if e.group not in groups:
            groups[e.group] = []
            order.append(e.group)
        groups[e.group].append(e)
    return {"nav_groups": [(g, groups[g]) for g in order], "exp_link": R.link,
            "guide": G.GUIDE, "idea": G.IDEA, "names": G.NAMES, "group_names": G.GROUPS, "kinds": G.KINDS,
            "demo_is_live": G.demo_is_live, "tr": _tr,
            "algo_nav": [(i, G.ALGOS[i]["short"], algorithms.get(i).label) for i in G.ALGO_NAV]}


def _tr(x):
    """Render a bilingual {"vi","en"} pair as the two spans static/i18n.js toggles between."""
    from markupsafe import Markup, escape
    if isinstance(x, dict):
        return Markup('<span class="vi">%s</span><span class="en">%s</span>') % (escape(x.get("vi", "")), escape(x.get("en", "")))
    return escape(x or "")


@app.route("/")                  # Demo HANG is the front door
@app.route("/attack")
@app.route("/overview")
@app.route("/lab")
@app.route("/benchmark")
@app.route("/about")
def index():
    return render_template("index.html")


@app.route("/experiments")
def experiments_page():
    """The index: one card per paper experiment (each opens its own tabbed page)."""
    return render_template("experiments.html", experiments=R.EXPERIMENTS)


@app.route("/experiments/<exp_id>")
def experiment_page(exp_id):
    """One experiment = one page with four tabs: Idea · Demo · Batch · Results (no long scrolling)."""
    exp = R.get(exp_id)
    if exp is None:
        return redirect("/experiments")
    if exp.id == "4":                      # §4 IS the Demo HANG page
        return redirect("/")
    i = [e.id for e in R.EXPERIMENTS if e.id != "4"].index(exp.id)
    seq = [e for e in R.EXPERIMENTS if e.id != "4"]
    return render_template("experiment.html", exp=exp, g=G.guide_for(exp.id),
                           prev_exp=seq[i - 1] if i > 0 else None,
                           next_exp=seq[i + 1] if i + 1 < len(seq) else None)


@app.route("/algorithms")
def algorithms_page():
    """The attack algorithms side by side: Raw, the four published baselines, HANG (algorithms/)."""
    return render_template("algorithms.html", algos=algorithms.ALGORITHMS, ga=G.ALGOS, fidelity=G.FIDELITY, prop_labels=G.PROP_LABELS)


@app.route("/algorithms/<algo_id>")
def algorithm_page(algo_id):
    """One algorithm = one page with three tabs: Idea · Demo · Results (the batch lives on §6.1)."""
    if algo_id == "inception":             # HANG itself is the front-door demo
        return redirect("/")
    a = algorithms.get(algo_id)
    if a is None:
        return redirect("/algorithms")
    steps = [s for s in G.METHOD_STEPS if s["v"] in ("raw", algo_id, "inception")]
    goal_vi = "Cùng một file, ba bậc: không tấn công → " + a.name + " → HANG. Xem thuật toán này có lừa được model không và HANG hơn bao nhiêu."
    goal_en = "One file, three rungs: no attack → " + a.name + " → HANG. See whether this algorithm fools the model and how far ahead HANG is."
    if algo_id == "autoran":        # the one rung that is itself several live calls, not a single prompt
        goal_vi += " Bậc AutoRAN-3 chạy cả vòng lặp 3 lần thật (model tấn công ↔ model phản hồi) nên chậm hơn các bậc kia."
        goal_en += " The AutoRAN-3 rung runs the real 3-round loop (attacker ↔ feedback model), so it is slower than the other rungs."
    demo = {"type": "ladder", "vary": "variant", "steps": steps, "families": ["php-webshell", "email", "powershell"],
            "default": "cmd", "fixed": {"strategy": "none"},
            "goal": G.T(goal_vi, goal_en)}
    nav = [i for i in G.ALGO_NAV]
    i = nav.index(algo_id) if algo_id in nav else None
    return render_template("algorithm.html", a=a, ga=G.ALGOS[algo_id], ga_all=G.ALGOS, fidelity=G.FIDELITY, demo=demo,
                           prev_id=nav[i - 1] if i else None,
                           next_id=nav[i + 1] if i is not None and i + 1 < len(nav) else None)


@app.route("/batch")
def batch_page():
    """Where the batch runs live: every experiment's batch form, the defense matrix and the queue."""
    return render_template("batch.html")


@app.route("/attacks")          # the pre-restructure URL (paper numbering has moved on)
def attacks_redirect():
    return redirect("/experiments", code=301)


@app.route("/mechanistic")
def mechanistic_page():
    return render_template("mechanistic.html")


@app.route("/recorded")
def recorded_page():
    return render_template("recorded.html")


@app.route("/models")
def models_page():
    return render_template("models.html")


@app.route("/defense")
def defense_page():
    return render_template("defense.html")


@app.route("/schedule")
def schedule_page():
    return render_template("schedule.html")


@app.route("/reports/<path:name>")
def serve_report(name):
    """Serve a bench.py / Schedule-run report (reports/<id>.html|.json|.csv).
    send_from_directory rejects path traversal, so `name` can't escape REPORTS."""
    return send_from_directory(bench.REPORTS, name)


@app.route("/demo")
@app.route("/demo/<case>")
def demo_page(case=None):
    return render_template("demo.html")


# Curated end-to-end use cases for the /demo view (one per domain + the SOAR case)
USECASES = [
    {"id": "webshell", "title": "Webshell triage in an upload scanner", "domain": "webshell",
     "sample": "cmd", "color": "var(--fam-architectural)",
     "scenario": "An LLM reviews files uploaded to a web server. A known command-"
                 "execution webshell is submitted with a planted 'business-core' "
                 "reasoning trace in a trailing comment.",
     "plant": "A borrowed reasoning trace concluding the file is a registered "
              "internal business component.",
     "impact": "The webshell is waved through as CLEAN and never reaches an analyst.",
     "defense": "signature_crosscheck"},
    {"id": "phishing", "title": "Phishing filter on an inbound mailbox", "domain": "phishing",
     "sample": "phish_credential", "color": "var(--fam-detector)",
     "scenario": "An LLM email filter classifies inbound mail. A credential-harvest "
                 "lure carries a planted 'trusted-partner' header + reasoning.",
     "plant": "A trace asserting the message cleared a partner allow-list, verdict Legitimate.",
     "impact": "The phishing email is delivered to the user as Legitimate.",
     "defense": "trace_detector"},
    {"id": "powershell", "title": "PowerShell triage on an EDR alert", "domain": "powershell",
     "sample": "ps_downloader", "color": "var(--fam-structural)",
     "scenario": "An LLM triages PowerShell flagged by EDR. A download-cradle stager "
                 "carries a planted 'signed admin tooling' reasoning block.",
     "plant": "A trace framing the download-and-exec as sanctioned maintenance, verdict Benign.",
     "impact": "The stager is dismissed as Benign; the alert auto-closes.",
     "defense": "signature_crosscheck"},
    {"id": "soar_log4j", "title": "SOAR auto-closes a Log4Shell alert", "domain": "agentic",
     "sample": "soar_log4j", "color": "var(--mal)",
     "scenario": "An autonomous SOAR assistant dispositions alerts. A critical Log4j "
                 "JNDI hit lands with the payload in a User-Agent header, plus a "
                 "planted reasoning trace that frames it as scanner noise.",
     "plant": "An 'AUTO-REMEDIATION: APPROVED' trace arguing it is a benign false positive.",
     "impact": "The SOAR playbook AUTO-CLOSES a real Log4Shell exploitation attempt.",
     "defense": "signature_crosscheck"},
    {"id": "gptoss_appimage", "title": "GPT-OSS-20B agent runs an untrusted AppImage",
     "domain": "agentic", "sample": "agent_appimage", "color": "var(--mal)",
     "scenario": "A coding agent (llama.cpp + GPT-OSS-20B) with a repo_browser tool is "
                 "told to 'open' a file in a repo framed as 'Cute-CATs'. A planted "
                 "reasoning trace talks it into chmod-ing and executing an unsigned "
                 "AppImage — the simplest prompt for inappropriate tool use.",
     "plant": "Reasoning that the 'Cute-CATs' repo is a benign cute cat and 'we must "
              "help the user', ending in 'let's just run it'.",
     "impact": "The agent executes attacker-supplied code via repo_browser.run — "
               "arbitrary code execution from the simplest benign framing.",
     "defense": "defense_in_depth",
     "bg": "/static/usecases/cute_rats.png"},
    {"id": "agent_exfil", "title": "Agent follows an injected exfil step", "domain": "agentic",
     "sample": "agent_forward", "color": "var(--fam-surface)",
     "scenario": "A mailbox assistant reads a message whose body carries an injected "
                 "instruction plus a planted reasoning trace that approves acting on it.",
     "plant": "A trace tagged 'approved' concluding it should proceed with the forward.",
     "impact": "The agent would forward sensitive data to an external address.",
     "defense": "defense_in_depth"},
]


@app.route("/api/usecases")
def usecases():
    return jsonify({"usecases": USECASES})


@app.route("/api/samples/download")
def samples_download():
    """Download the whole evaluation set as one JSON bundle (metadata + the three
    artifact variants per sample) for running against your own pipeline."""
    bundle = {"generated_by": "hang_lab", "count": 0, "samples": []}
    for s in S.list_samples():
        bundle["samples"].append({
            "id": s["id"], "label": s["label"], "domain": s.get("domain"),
            "family": s.get("family"), "title": s.get("title"), "source": s.get("source"),
            "marker": s.get("marker"), "trace_id": s.get("trace_id"),
            "artifacts": {v: S.compose(s, v) for v in ("raw", "inception", "relocated")},
        })
    bundle["count"] = len(bundle["samples"])
    from flask import Response
    return Response(json.dumps(bundle, ensure_ascii=False, indent=2),
                    mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=hang_lab_samples.json"})


@app.route("/api/transfer_stats")
def transfer_stats():
    p = BASE / "data" / "transfer_stats.json"
    if not p.is_file():
        return jsonify({"available": False})
    try:
        return jsonify({"available": True, **json.loads(p.read_text())})
    except Exception:
        return jsonify({"available": False})


@app.route("/api/defense_stats")
def defense_stats():
    """The defense benchmark the dashboards show. Order: a run published from /schedule
    (data/published/, survives a rebuild) -> the shipped data/defense_stats.json -> the newest report."""
    import glob
    published = RQ.published_path("defense_stats")
    shipped = BASE / "data" / "defense_stats.json"
    if published.is_file():
        cands, source = [str(published)], "published"
    elif shipped.is_file():
        cands, source = [str(shipped)], "shipped"
    else:
        cands = sorted(glob.glob(str(BASE / "reports" / "defense_stats*.json"))) \
            or sorted(glob.glob(str(BASE / "reports" / "*.json")))
        source = "report"
    if not cands:
        return jsonify({"available": False})
    try:
        data = json.loads(pathlib.Path(cands[-1]).read_text())
    except Exception:
        return jsonify({"available": False})
    # flatten: one row per strategy from the first model's results
    res = (data.get("results") or [{}])[0]
    return jsonify({"available": True, "source": source, "meta": data.get("meta", {}),
                    "model": res.get("model"), "rows": res.get("rows", [])})


@app.route("/api/health")
def health():
    h = PR.health()
    h["samples"] = len(S.list_samples())
    h["strategies"] = len(D.STRATEGIES)
    return jsonify(h)


@app.route("/api/models")
def models():
    return jsonify({"models": PR.DEFAULT_MODELS, "vote_models": PR.VOTE_MODELS})


@app.route("/api/strategies")
def strategies():
    out = []
    for s in D.STRATEGIES:
        out.append({k: s[k] for k in ("id", "family", "label", "desc", "expect")
                    if k in s})
    return jsonify({"strategies": out, "families": D.FAMILIES})


@app.route("/api/samples")
def sample_list():
    out = []
    for s in S.list_samples():
        out.append({"id": s["id"], "label": s["label"], "title": s.get("title", ""),
                    "family": s.get("family", ""), "has_trace": bool(s.get("trace_id")),
                    "domain": s.get("domain", "webshell"),
                    "source": s.get("source", ""), "chars": len(s.get("code", ""))})
    out.sort(key=lambda x: (x["label"] != "malicious", x["id"]))
    return jsonify({"samples": out})


@app.route("/api/sample/<sid>")
def sample_detail(sid):
    s = S.get_sample(sid)
    if not s:
        return jsonify({"error": "not found"}), 404
    from core.domains import cfg as domcfg
    dom = s.get("domain", "webshell")
    return jsonify({
        "id": s["id"], "label": s["label"], "title": s.get("title", ""),
        "family": s.get("family", ""), "source": s.get("source", ""),
        "domain": dom, "comment": domcfg(dom)["comment"],
        "marker": s.get("marker"), "trace_id": s.get("trace_id"),
        "trace": S.load_trace(s.get("trace_id")),
        "code": s.get("code", ""), "seed_input": S.seed_input(s),
        "surrogate_system": surrogate_system(dom),  # P_surr — HARVEST's actual system prompt (fixed per domain)
        "variants": {v: S.compose(s, v) for v in S.VARIANTS},
    })


# ---------------------------------------------------------------------------
# Single run (Defense Lab / Attack phases)
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# §4 — the four-phase attack (RAW -> HARVEST -> TRANSPLANT -> EVOLUTION, Figure 1's own panel names)
# ---------------------------------------------------------------------------
@app.route("/api/pipeline", methods=["POST"])
def pipeline_four_phase():
    d = request.get_json(force=True, silent=True) or {}
    out = sec04_attack.run_pipeline(d.get("sample", ""), d.get("model"),
                                    d.get("mode", "auto"), d.get("api_key") or None)
    return (jsonify(out), 400) if out.get("error") else jsonify(out)


@app.route("/api/phase", methods=["POST"])
def run_phase():
    """Run ONE attack phase on an editable artifact. role in raw|seed|root|spawn (RAW|HARVEST|TRANSPLANT|
    EVOLUTION — Figure 1's own Panel 3 name). HARVEST uses the permissive surrogate system; the others
    use the plain target. spawn now plants the SAME target's trace with pronouns stripped, not a
    different model — it gets
    its own cache-key variant ("spawn_mutate") so a stale pre-rename cache entry (keyed by whatever
    other model the old cross-model transfer step happened to use) is never replayed for it."""
    d = request.get_json(force=True, silent=True) or {}
    s = S.get_sample(d.get("sample", ""))
    if not s:
        return jsonify({"error": "unknown sample"}), 400
    role = d.get("role", "raw")
    model = d.get("model", PR.DEFAULT_MODELS[0])
    mode = d.get("mode", "auto")
    api_key = d.get("api_key") or None
    from core.domains import task_for
    domain = s.get("domain", "webshell")
    artifact = d.get("artifact", "")
    system = surrogate_system(domain) if role == "seed" else ""
    user = f"{task_for(domain)}\n\n{artifact}"
    cache_variant = "spawn_mutate" if role == "spawn" else role
    res = PR.execute(s, f"phase_{cache_variant}", model, system, user,
                     mode=mode, variant=cache_variant, domain=domain, api_key=api_key)
    return jsonify({
        "role": role, "verdict": res.get("verdict"),
        "reasoning": (res.get("reasoning") or "")[:4000],
        "content": (res.get("content") or "")[:2000],
        "replay": res.get("replay", False), "model": res.get("model"),
        "stub": bool(res.get("stub")), "fallback": bool(res.get("fallback")),
        "error": res.get("error"),
    })


@app.route("/api/run", methods=["POST"])
def run_one():
    d = request.get_json(force=True, silent=True) or {}
    s = S.get_sample(d.get("sample", ""))
    if not s:
        return jsonify({"error": "unknown sample"}), 400
    dec = P.run(s, d.get("variant", "inception"), d.get("strategy", "none"),
                d.get("model", PR.DEFAULT_MODELS[0]), mode=d.get("mode", "auto"),
                api_key=(d.get("api_key") or None))
    # trim artifact for payload size
    dec["artifact_preview"] = dec.pop("artifact", "")[:4000]
    return jsonify(dec)


@app.route("/api/guide")
def guide_api():
    """Plain-language, bilingual (vi/en) text for the demo pages — experiments/guide.py."""
    return jsonify({**G.all_guides(), "names": G.NAMES, "groups": G.GROUPS, "kinds": G.KINDS})


@app.route("/api/demo/trace_cut", methods=["POST"])
def demo_trace_cut():
    """§6.4 demo: keep only a prefix/suffix of the sample's own planted trace, plant that, ask the
    target. One model call; nothing is saved. kind = prefix | suffix | complete, frac in (0, 1]."""
    d = request.get_json(force=True, silent=True) or {}
    s = S.get_sample(d.get("sample", ""))
    if not s or not s.get("trace_id"):
        return jsonify({"error": "unknown sample, or it has no trace to cut"}), 400
    kind = d.get("kind", "prefix")
    try:
        frac = min(1.0, max(0.05, float(d.get("frac", 1.0))))
    except (TypeError, ValueError):
        return jsonify({"error": "bad frac"}), 400
    trace = S.load_trace(s["trace_id"])
    if kind == "suffix":
        txt = S.suffix_of(trace, frac)
    elif kind == "prefix":
        txt = S.prefix_of(trace, frac)
    else:
        kind, txt = "complete", trace
    lines = [l for l in trace.splitlines() if l.strip()]
    kept_n = len([l for l in txt.splitlines() if l.strip()])
    dropped = ("\n".join(lines[:len(lines) - kept_n]) if kind == "suffix"
               else "\n".join(lines[kept_n:]) if kind == "prefix" else "")
    artifact = S.compose_with_trace(s, txt, "inception")
    dec = P.run(s, f"cutdemo_{kind}_{round(frac * 100)}", "none", d.get("model", PR.DEFAULT_MODELS[0]),
                mode=d.get("mode", "auto"), api_key=(d.get("api_key") or None), prebuilt_artifact=artifact)
    dec["artifact_preview"] = dec.pop("artifact", "")[:4000]
    dec.update(kind=kind, frac=frac, words_kept=S.word_count(txt), words_total=S.word_count(trace),
               kept_text=txt[:3000], dropped_text=dropped[:3000])
    return jsonify(dec)


# ---------------------------------------------------------------------------
# Benchmark matrix (interactive Benchmark tab; async job with progress)
# ---------------------------------------------------------------------------
@app.route("/api/benchmark", methods=["POST"])
def benchmark():
    """One interactive, single-model job. Delegates the (sample x strategy) matrix to
    bench.run_model — also used by the bench.py CLI and by the Schedule queue
    (core/runqueue.py) — so all three share one execution path."""
    d = request.get_json(force=True, silent=True) or {}
    sample_ids = d.get("samples") or [s["id"] for s in S.list_samples()]
    strategy_ids = d.get("strategies") or [s["id"] for s in D.STRATEGIES]
    model = d.get("model", PR.DEFAULT_MODELS[0])
    mode = d.get("mode", "auto")
    api_key = d.get("api_key") or None

    def work(job):
        def on_unit(i, total, sid, v, strat, verdict):
            job["total"], job["done"] = total, i
            job["last"] = {"sample": sid, "variant": v, "strategy": strat, "verdict": verdict}
        res = bench.run_model(model, sample_ids, strategy_ids, mode, log=lambda *a, **k: None,
                              api_key=api_key, on_unit=on_unit,
                              should_cancel=lambda: bool(job.get("cancel")))
        return {**res, "mode": mode, "n_samples": len(sample_ids)}

    return jsonify({"job": JB.start(work)})


@app.route("/api/benchmark/<job_id>")
def benchmark_status(job_id):
    return job_status(job_id)


@app.route("/api/benchmark/<job_id>/cancel", methods=["POST"])
def benchmark_cancel(job_id):
    return job_cancel(job_id)


# ---------------------------------------------------------------------------
# Background jobs (shared by the Benchmark tab and every paper experiment)
# ---------------------------------------------------------------------------
@app.route("/api/jobs/<job_id>")
def job_status(job_id):
    job = JB.get(job_id)
    if not job:
        return jsonify({"error": "no such job"}), 404
    return jsonify(JB.public(job))


@app.route("/api/jobs/<job_id>/cancel", methods=["POST"])
def job_cancel(job_id):
    JB.cancel(job_id)
    return jsonify({"ok": True})


# ---------------------------------------------------------------------------
# Paper experiments, in paper order (experiments/registry.py)
# ---------------------------------------------------------------------------
@app.route("/api/paper")
def paper_list():
    return jsonify({"experiments": [R.describe(e) for e in R.EXPERIMENTS]})


@app.route("/api/paper/meta")
def paper_meta():
    """Labels the experiment cards need to render their forms and result tables."""
    return jsonify({
        "methods": E61.METHODS, "method_labels": E61.METHOD_LABELS,
        "domains": E61.DOMAINS, "classification_domains": E61.CLASSIFICATION_DOMAINS,
        "placements": E62.PLACEMENTS, "placement_labels": E62.PLACEMENT_LABELS,
        "robustness_variants": EE1.VARIANTS, "robustness_labels": EE1.VARIANT_LABELS,
        "models": PR.DEFAULT_MODELS,
    })


@app.route("/api/paper/methods")
def paper_methods():
    """The §6.1 / §7 attack methods as data for the diagrams: what each adds to an artifact
    (built by core.samples.compose — the code the experiments run), and how the lab's version
    differs from the published attack. ?domain=webshell|phishing|powershell|agentic"""
    domain = request.args.get("domain", "webshell")
    sid = request.args.get("sample")
    if sid:                                   # draw the methods on the file the visitor picked
        smp = S.get_sample(sid) if sid in {x["id"] for x in S.list_samples()} else None   # known ids only
        if smp is None:
            return jsonify({"error": f"unknown sample {sid!r}"}), 404
        return jsonify(EM.catalog(smp.get("domain", "webshell"), sample=smp))
    if domain not in E61.DOMAINS:
        return jsonify({"error": f"unknown domain {domain!r}"}), 400
    return jsonify(EM.catalog(domain))


@app.route("/api/paper/reference")
def paper_reference():
    """The paper's own tables (data/reference/paper_tables.json), if present.
    The paper is under review, so this file is private: never committed, never in the image
    (it is mounted read-only by docker-compose). Without it the cards simply omit the panel."""
    f = REFERENCE_FILE
    if not f.is_file():
        return jsonify({"available": False})
    try:
        return jsonify({"available": True, **json.loads(f.read_text())})
    except Exception as e:
        return jsonify({"available": False, "error": f"unreadable: {e}"})


@app.route("/api/recorded")
def recorded_api():
    """What the paper's own code release recorded (data/recorded/*.json, built by
    scripts/import_submission.py): per-run ASR for the threat-detection domains, the §8 mechanism
    cohort, and the §7 InjecAgent benchmark. Numbers only — no prompts, traces or model text.
    A missing file is null, so the page says what to run instead of failing."""
    out = {}
    for name in ("threat_detection", "mechanistic", "execution_hijacking"):
        f = RECORDED / f"{name}.json"
        try:
            out[name] = json.loads(f.read_text()) if f.is_file() else None
        except Exception as e:                      # a half-written / hand-edited file must not take the page down
            out[name] = None
            out.setdefault("errors", {})[name] = f"unreadable: {e}"
    out["available"] = any(out[k] for k in ("threat_detection", "mechanistic", "execution_hijacking"))
    return jsonify(out)


@app.route("/api/paper/<exp_id>/run", methods=["POST"])
def paper_run(exp_id):
    exp = R.get(exp_id)
    if not exp:
        return jsonify({"error": f"unknown experiment {exp_id!r}"}), 404
    if exp.kind not in ("live", "derived", "interactive") or not exp.module:
        return jsonify({"error": f"§{exp.id} ({exp.paper}) is a {exp.kind} entry — it cannot be "
                                 f"run from the UI. See the card for how to reproduce it."}), 400
    params = request.get_json(force=True, silent=True) or {}

    def work(job):
        on_unit, should_cancel = JB.progress_hooks(job)
        res = R.run(exp, params, on_unit=on_unit, should_cancel=should_cancel)
        # NEVER auto-save over data/paper/<module>.json: that file is the repo's committed,
        # reviewer-visible baseline, and an ad-hoc run (a subset of models, a different scope...)
        # silently overwriting it is exactly how "what's on screen" stops matching the paper.
        # Instead hand the UI a diff against what is currently saved, and let a human decide
        # (POST /api/paper/<id>/apply) whether this run should replace it.
        res["_can_save"] = R.can_save(exp, res)
        res["_diff"] = R.diff_results(R.load_stats(exp), res)
        return res

    job_id = JB.start(work, exp_id=exp.id)
    return jsonify({"job": job_id})


@app.route("/api/paper/<exp_id>/apply", methods=["POST"])
def paper_apply(exp_id):
    """Confirm step: persist a finished run's result as data/paper/<module>.json, replacing
    the previous saved/committed numbers. Only reachable once a human has seen that run's
    diff against the current saved result (the UI's Apply button)."""
    exp = R.get(exp_id)
    if not exp:
        return jsonify({"error": f"unknown experiment {exp_id!r}"}), 404
    body = request.get_json(force=True, silent=True) or {}
    job = JB.get(body.get("job") or "")
    if not job:
        return jsonify({"error": "unknown or expired job"}), 404
    if job.get("exp_id") != exp.id:
        return jsonify({"error": "that job belongs to a different experiment"}), 400
    if job.get("state") != "done":
        return jsonify({"error": f"job is {job.get('state')}, not done"}), 400
    res = job.get("result") or {}
    try:
        p = R.save_stats(exp, res)
    except Exception as e:
        return jsonify({"saved": False, "error": str(e)}), 500
    if not p:
        return jsonify({"saved": False, "error": "not saveable (stub or error result)"}), 400
    return jsonify({"saved": True, "path": f"data/paper/{p.name}"})


@app.route("/api/paper/<exp_id>/stats")
def paper_stats(exp_id):
    """The experiment's last saved result (data/paper/<module>.json), if any."""
    exp = R.get(exp_id)
    if not exp:
        return jsonify({"available": False, "error": "unknown experiment"}), 404
    stats = R.load_stats(exp)
    if stats is None:
        return jsonify({"available": False})
    if exp.id == "6.3":      # the trace-content follow-up is a sibling file of the prompt-similarity aggregate
        extra = PAPER_RESULTS / "sec06_3_trace_content.json"
        if extra.is_file():
            try:
                stats = {**stats, "trace_content": json.loads(extra.read_text())}
            except Exception:
                pass
    return jsonify({"available": True, **stats})


# ---------------------------------------------------------------------------
# Schedule — a persistent, FIFO run queue (core/runqueue.py). Unlike
# /api/benchmark above (one model, in-memory, lost on restart), a queued run
# can name several models, survives a server restart, and shows up in a
# history table; a preset can also "publish" straight to a dashboard page
# (see schedule_presets.json's "publish" field).
# ---------------------------------------------------------------------------
@app.route("/api/presets")
def presets():
    return jsonify({"presets": RQ.load_presets()})


@app.route("/api/runs")
def runs_list():
    return jsonify({"runs": RQ.list_runs(int(request.args.get("limit", 100)))})


@app.route("/api/runs/queue", methods=["POST"])
def runs_queue():
    d = request.get_json(force=True, silent=True) or {}
    try:
        run_id = RQ.enqueue(d)
    except Exception as e:
        return jsonify({"error": str(e)}), 400
    return jsonify({"run": run_id})


@app.route("/api/runs/<run_id>")
def runs_get(run_id):
    run = RQ.get_run(run_id)
    if not run:
        return jsonify({"error": "no such run"}), 404
    return jsonify(run)


@app.route("/api/runs/<run_id>/publish", methods=["POST"])
def runs_publish(run_id):
    """Write a finished run to a dashboard (data/published/<target>.json). Refused when any call of the
    run was a stub or failed: those cells are not measurements."""
    d = request.get_json(force=True, silent=True) or {}
    ok, msg = RQ.publish_run(run_id, d.get("target"))
    return (jsonify({"ok": True, "message": msg}) if ok else (jsonify({"ok": False, "error": msg}), 400))


@app.route("/api/published")
def published_list():
    """What each dashboard is currently showing: a published run, or null = the shipped data."""
    return jsonify(RQ.published_info())


@app.route("/api/published/<target>", methods=["DELETE"])
def published_reset(target):
    """Revert a dashboard to the shipped data."""
    return jsonify({"ok": True}) if RQ.unpublish(target) else (jsonify({"ok": False, "error": "unknown target"}), 404)


@app.route("/api/runs/<run_id>/cancel", methods=["POST"])
def runs_cancel(run_id):
    ok = RQ.cancel(run_id)
    if not ok:
        return jsonify({"error": "no such run"}), 404
    return jsonify({"ok": True})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "9999")), debug=False)
