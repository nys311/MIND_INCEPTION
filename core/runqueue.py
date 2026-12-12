"""
Persistent run queue for the Schedule page.

Lets the dashboard queue up a named preset (see schedule_presets.json) or
a custom (models x samples x strategies) matrix, run them one at a time in a
background worker — so a multi-model sweep can be kicked off and left running
unattended — and keeps a durable history on disk that survives a restart.

Each run is one JSON file under data/runs/<id>.json; a small manifest
(data/runs/_index.json) lists every run's summary so the Schedule page can
render history without reading every run file. State machine:

    queued -> running -> done | error | cancelled

Only one run executes at a time (FIFO). That matches how this app already
treats concurrency: gunicorn runs a single worker process (-w 1, see
Dockerfile) so in-process state is never split across processes, and running
several matrices against the same provider key at once would just fight over
the same rate limit anyway. A run naming several models (config["models"] has
more than one entry) walks them in sequence inside that one slot instead of
queuing one run per model.
"""
import json
import time
import uuid
import pathlib
import threading
import datetime as dt

import bench
from core import samples as S

BASE = pathlib.Path(__file__).resolve().parent.parent
RUNS_DIR = BASE / "data" / "runs"
RUNS_DIR.mkdir(parents=True, exist_ok=True)
INDEX_PATH = RUNS_DIR / "_index.json"
REPORTS = BASE / "reports"
PUBLISHED = BASE / "data" / "published"       # what the dashboards read first (mounted by docker-compose, so it survives a rebuild)
# dashboards a finished run can be published to: name -> what reads it
PUBLISH_TARGETS = {"defense_stats": "Defense Lab + Overview dashboard (/api/defense_stats)"}

_LOCK = threading.Lock()          # serializes every read-modify-write of a run file + index
_WORKER_LOCK = threading.Lock()   # guards lazy worker-thread startup
_worker_started = False
_RUN_KEYS = {}                    # run_id -> api_key; memory-only, never written to disk


def _now():
    return dt.datetime.now().isoformat(timespec="seconds")


def _run_path(run_id):
    return RUNS_DIR / f"{run_id}.json"


def _read_index():
    if INDEX_PATH.is_file():
        try:
            return json.loads(INDEX_PATH.read_text())
        except Exception:
            return {}
    return {}


def provenance(results):
    """Where the numbers of a finished run come from. A decision is NOT a measurement when it is a
    heuristic stub (REPLAY miss / failed live call) or when its call errored — a run containing any
    of those must never be published to a dashboard as if it were measured."""
    n = stub = failed = cached = local = 0
    for res in results or []:
        for d in res.get("decisions", []):
            n += 1
            if d.get("stub"):
                stub += 1
            elif d.get("stage") == "error":
                failed += 1
            elif d.get("local"):
                local += 1                  # decided by a rule-based detector: no model was called
            elif d.get("replay"):
                cached += 1
    return {"decisions": n, "stub": stub, "failed": failed, "cached": cached, "local": local,
            "live": n - stub - failed - cached - local}


def publishable(run):
    """(ok, reason) — may this run be written to a dashboard?

    The dashboards show the WHOLE defense battery on the WHOLE sample set, so a run is publishable only if
    it (1) finished, (2) covers every defense and every artifact — otherwise publishing it would replace
    the dashboard with a partial table — and (3) is fully measured: no stub, none failed."""
    if run.get("state") != "done":
        return False, f"run is {run.get('state')}, not done"
    if not run.get("results"):
        return False, "run has no results"
    cfg = run.get("config") or {}
    all_strats, have = set(bench.pick_strategies("all")), set(cfg.get("strategy_ids") or [])
    if all_strats - have:
        return False, (f"it covers {len(have & all_strats)} of {len(all_strats)} defenses, and the dashboard shows the whole "
                       f"battery — use the full_matrix preset (or strategies = all) to publish")
    n_all, n_have = len(S.list_samples()), len(cfg.get("sample_ids") or [])
    if n_have < n_all:
        return False, f"it covers {n_have} of {n_all} artifacts — use scope = all to publish"
    pv = run.get("prov") or provenance(run["results"])
    if pv["stub"] or pv["failed"]:
        return False, (f"{pv['stub']} stub and {pv['failed']} failed call(s) out of {pv['decisions']} — "
                       f"those cells are not measurements; re-run in LIVE mode (needs an API key)")
    return True, ""


def _summary(run):
    """The lightweight projection list_runs() serves — no decisions/rows, so
    listing history never has to parse every run's full result payload."""
    cfg = run.get("config", {})
    return {
        "id": run.get("id"), "name": run.get("name"), "label": run.get("label"),
        "state": run.get("state"), "created_at": run.get("created_at"),
        "started_at": run.get("started_at"), "finished_at": run.get("finished_at"),
        "error": run.get("error"), "report": run.get("report"),
        "models": cfg.get("models", []), "mode": cfg.get("mode"),
        "n_samples": len(cfg.get("sample_ids", [])),
        "n_strategies": len(cfg.get("strategy_ids", [])),
        "progress": run.get("progress", {}),
        "prov": run.get("prov"), "publish": run.get("publish"),
        "publishable": publishable(run)[0] if run.get("state") == "done" else False,
        "block_reason": publishable(run)[1] if run.get("state") == "done" else "",
    }


def _read_run_unlocked(run_id):
    p = _run_path(run_id)
    if not p.is_file():
        return None
    try:
        return json.loads(p.read_text())
    except Exception:
        return None


def _update_run(run_id, mutate):
    """Read-modify-write one run file plus the index under one lock, so a
    progress tick from the worker and a cancel click from a request thread
    can never clobber each other. mutate(run) edits `run` in place."""
    with _LOCK:
        run = _read_run_unlocked(run_id)
        if run is None:
            return None
        mutate(run)
        _run_path(run_id).write_text(json.dumps(run, ensure_ascii=False, indent=2))
        idx = _read_index()
        idx[run_id] = _summary(run)
        INDEX_PATH.write_text(json.dumps(idx, ensure_ascii=False, indent=2))
        return run


def _create_run(run):
    with _LOCK:
        _run_path(run["id"]).write_text(json.dumps(run, ensure_ascii=False, indent=2))
        idx = _read_index()
        idx[run["id"]] = _summary(run)
        INDEX_PATH.write_text(json.dumps(idx, ensure_ascii=False, indent=2))


# ---------------------------------------------------------------------------
# Preset definitions (schedule_presets.json at the repo root). A preset is a
# named defense-matrix configuration (App. E.2 / App. H); the paper-order
# experiments (§4-§8, App. C-H) live in experiments/registry.py, not here.
# ---------------------------------------------------------------------------
def load_presets():
    p = BASE / "schedule_presets.json"
    if not p.is_file():
        return {}
    try:
        return json.loads(p.read_text())
    except Exception:
        return {}


def resolve_config(payload):
    """Turn a /api/runs/queue request body into a concrete, reproducible run
    config. payload may name a preset ({"preset": "full_matrix"}; the older key
    "experiment" is still accepted) whose entry in schedule_presets.json is the
    base, with any other key in the payload overriding it — so the UI's custom
    form and the named presets share one path — or payload may omit the preset
    for a fully custom run.
    sample_ids/strategy_ids are resolved to a concrete list up front so a run
    stays reproducible even if the sample set or strategy registry changes
    later."""
    presets = load_presets()
    name = payload.get("preset") or payload.get("experiment") or ""
    cfg = dict(presets.get(name, {}))
    for k, v in payload.items():
        if k in ("preset", "experiment", "api_key") or v in (None, ""):
            continue
        cfg[k] = v

    scope = cfg.get("scope", "all")
    domains = cfg.get("domains") or None
    per_domain = int(cfg.get("per_domain", 0) or 0)
    resolved = {
        "models": cfg.get("models") or [bench.PR.DEFAULT_MODELS[0]],
        "sample_ids": cfg.get("sample_ids") or bench.pick_samples(scope, domains, per_domain),
        "strategy_ids": bench.pick_strategies(cfg.get("strategies", "core")),
        "scope": scope, "domains": domains or [], "per_domain": per_domain,
        "mode": cfg.get("mode", "auto"), "publish": cfg.get("publish"),
    }
    label = cfg.get("label") or name or "custom"
    return resolved, label


def enqueue(payload):
    cfg, label = resolve_config(payload)
    run_id = uuid.uuid4().hex[:12]
    run = {
        "id": run_id, "name": (payload.get("preset") or payload.get("experiment") or "custom"), "label": label,
        "config": cfg, "state": "queued",
        "created_at": _now(), "started_at": None, "finished_at": None,
        "progress": {"model": None, "model_index": 0, "model_total": len(cfg["models"]),
                     "done": 0, "total": 0, "last": None},
        "error": None, "report": None, "results": None,
    }
    if payload.get("api_key"):
        _RUN_KEYS[run_id] = payload["api_key"]
    _create_run(run)
    _ensure_worker()
    return run_id


def get_run(run_id):
    with _LOCK:
        return _read_run_unlocked(run_id)


def list_runs(limit=100):
    with _LOCK:
        idx = _read_index()
    rows = sorted(idx.values(), key=lambda r: r.get("created_at") or "", reverse=True)
    return rows[:limit]


def cancel(run_id):
    def mutate(run):
        if run["state"] == "queued":
            run["state"] = "cancelled"
            run["finished_at"] = _now()
        elif run["state"] == "running":
            run["_cancel"] = True
    run = _update_run(run_id, mutate)
    if run:
        _RUN_KEYS.pop(run_id, None)
    return run is not None


# ---------------------------------------------------------------------------
# Publishing a finished run to a dashboard
# ---------------------------------------------------------------------------
def published_path(target):
    return PUBLISHED / f"{target}.json"


def _write_published(target, meta, results, run_id):
    if target not in PUBLISH_TARGETS:
        raise ValueError(f"unknown publish target {target!r} (one of: {', '.join(PUBLISH_TARGETS)})")
    PUBLISHED.mkdir(parents=True, exist_ok=True)
    published_path(target).write_text(json.dumps(
        {"meta": {**meta, "published_run": run_id, "published_at": _now()}, "results": results},
        ensure_ascii=False, indent=2))


def publish_run(run_id, target=None):
    """Write a finished, fully measured run to a dashboard. Returns (ok, message)."""
    run = get_run(run_id)
    if not run:
        return False, "unknown run"
    target = target or run.get("config", {}).get("publish") or "defense_stats"
    if target not in PUBLISH_TARGETS:
        return False, f"unknown publish target {target!r} (one of: {', '.join(PUBLISH_TARGETS)})"
    ok, why = publishable(run)
    if not ok:
        return False, why
    meta = run.get("meta") or _meta_from_report(run)
    try:
        _write_published(target, meta, run["results"], run_id)
    except Exception as e:
        return False, f"could not write: {e}"
    rec = {"target": target, "status": "published", "at": _now()}
    _update_run(run_id, lambda r: r.update(publish=rec))
    return True, f"published to data/published/{target}.json"


def _meta_from_report(run):
    rp = (run.get("report") or {}).get("json")
    try:
        return json.loads((BASE / rp).read_text()).get("meta", {}) if rp else {}
    except Exception:
        return {}


def published_info():
    """{target: {run, at, decisions…} | None} — what each dashboard is currently showing."""
    out = {}
    for t, what in PUBLISH_TARGETS.items():
        p = published_path(t)
        info = None
        if p.is_file():
            try:
                m = json.loads(p.read_text()).get("meta", {})
                info = {"run": m.get("published_run"), "at": m.get("published_at"), "mode": m.get("mode"),
                        "decisions": m.get("decisions"), "live": m.get("live_decisions"),
                        "cached": m.get("cached_decisions")}
            except Exception:
                info = {"error": "unreadable"}
        out[t] = {"reads": what, "published": info}
    return out


def unpublish(target):
    """Go back to the shipped data for this dashboard."""
    if target not in PUBLISH_TARGETS:
        return False
    p = published_path(target)
    if p.is_file():
        p.unlink()
    return True


# ---------------------------------------------------------------------------
# Worker
# ---------------------------------------------------------------------------
def _next_queued():
    with _LOCK:
        idx = _read_index()
    queued = [r for r in idx.values() if r.get("state") == "queued"]
    queued.sort(key=lambda r: r.get("created_at") or "")
    return queued[0]["id"] if queued else None


def _claim(run):
    if run["state"] != "queued":
        return
    run["state"] = "running"
    run["started_at"] = _now()


def _execute(run_id):
    claimed = _update_run(run_id, _claim)
    if not claimed or claimed["state"] != "running":
        return  # already cancelled out from under us between pick and claim
    api_key = _RUN_KEYS.pop(run_id, None)
    cfg = claimed["config"]
    results = []

    def should_cancel():
        with _LOCK:
            fresh = _read_run_unlocked(run_id)
        return bool(fresh and fresh.get("_cancel"))

    def on_unit(i, total, sid, v, strat, verdict):
        _update_run(run_id, lambda r: r["progress"].update(
            done=i, total=total,
            last={"sample": sid, "variant": v, "strategy": strat, "verdict": verdict}))

    try:
        for mi, model in enumerate(cfg["models"]):
            if should_cancel():
                break
            _update_run(run_id, lambda r: r["progress"].update(
                model=model, model_index=mi, done=0, total=0))
            results.append(bench.run_model(
                model, cfg["sample_ids"], cfg["strategy_ids"], cfg["mode"],
                log=lambda *a, **k: None, api_key=api_key,
                on_unit=on_unit, should_cancel=should_cancel))
    except Exception as e:
        _update_run(run_id, lambda r: r.update(state="error", error=str(e), finished_at=_now()))
        return

    cancelled = should_cancel()
    n_mal = sum(1 for s in S.list_samples()
                if s["id"] in cfg["sample_ids"] and s["label"] == "malicious")
    meta = {"ts": _now(), "mode": cfg["mode"], "n_samples": len(cfg["sample_ids"]),
            "n_mal": n_mal, "n_ben": len(cfg["sample_ids"]) - n_mal,
            "n_strategies": len(cfg["strategy_ids"])}
    prov = provenance(results)
    meta.update(decisions=prov["decisions"], stub_decisions=prov["stub"], failed_decisions=prov["failed"],
                cached_decisions=prov["cached"], live_decisions=prov["live"], local_decisions=prov["local"])
    REPORTS.mkdir(exist_ok=True)
    report, extra_error = None, None
    try:
        (REPORTS / f"{run_id}.json").write_text(
            json.dumps({"meta": meta, "results": results}, ensure_ascii=False, indent=2))
        bench.write_html(results, meta, REPORTS / f"{run_id}.html")
        report = {"json": f"reports/{run_id}.json", "html": f"reports/{run_id}.html"}
    except Exception as e:
        extra_error = f"report write failed: {e}"

    # A preset with a "publish" target feeds a dashboard automatically — but ONLY a complete, clean run
    # (see publishable(): every defense and artifact covered, no stub, none failed). Anything else is left unpublished and says why;
    # a clean run can still be published later by hand (publish_run / the Publish button).
    publish = None
    target = cfg.get("publish")
    if target:
        ok, why = publishable({"state": "cancelled" if cancelled else "done", "results": results,
                               "prov": prov, "config": cfg})
        if not ok:
            publish = {"target": target, "status": "blocked" if not cancelled else "skipped", "reason": why}
        else:
            try:
                _write_published(target, meta, results, run_id)
                publish = {"target": target, "status": "published", "at": _now()}
            except Exception as e:
                publish = {"target": target, "status": "error", "reason": str(e)}
                extra_error = (extra_error + " | " if extra_error else "") + f"publish failed: {e}"

    def finish(r):
        r["results"] = results
        r["meta"] = meta
        r["prov"] = prov
        r["publish"] = publish
        r["report"] = report
        r["state"] = "cancelled" if cancelled else "done"
        r["finished_at"] = _now()
        if extra_error:
            r["error"] = extra_error
    _update_run(run_id, finish)


def _worker_loop():
    while True:
        run_id = _next_queued()
        if run_id:
            try:
                _execute(run_id)
            except Exception:
                pass
        else:
            time.sleep(1.5)


def _ensure_worker():
    global _worker_started
    with _WORKER_LOCK:
        if not _worker_started:
            _worker_started = True
            threading.Thread(target=_worker_loop, daemon=True).start()


def resume_incomplete():
    """Call once at process start. A run left "running" by a prior process
    (killed mid-run) can never progress — it isn't in the queue, the worker
    thread that owned it is gone — so mark it an error instead of leaving a
    phantom in-progress row in the history forever."""
    with _LOCK:
        idx = _read_index()
    stuck = [rid for rid, s in idx.items() if s.get("state") == "running"]
    for rid in stuck:
        _update_run(rid, lambda r: r.update(
            state="error", error="interrupted by a server restart", finished_at=_now()))
    return len(stuck)
