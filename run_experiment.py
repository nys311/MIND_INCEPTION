#!/usr/bin/env python3
"""
Run the paper's experiments from the command line, in paper order.

    python run_experiment.py list                      # the table of contents (§4 … App. C)
    python run_experiment.py run 6.1 --mode replay     # one experiment, offline & instant
    python run_experiment.py run 6.2 --sources openai/gpt-oss-120b --targets openai/gpt-oss-20b
    python run_experiment.py all --mode replay         # every runnable one, §4 → §11, offline
    python run_experiment.py show 6.1                  # print the last saved result

Modes (same as the web UI): `replay` serves cached runs (no key, no network), `live`
calls the models (needs OPENROUTER_API_KEY in .env), `auto` = cache first, then live.

`run`/`all` NEVER overwrite data/paper/<experiment>.json on their own — that file is the
repo's committed, reviewer-visible baseline, and a casual run (a subset of models, a
different scope...) silently replacing it is exactly how "what's on screen" stops matching
the paper. Instead the command prints a cell-by-cell diff against the current saved result;
pass --save to actually replace it once you've looked at the diff.

LOCAL TRIAL WITH THE WITHHELD TRACES (never committed, never in the image):

    python run_experiment.py run 6.1 --traces withheld --mode auto --domains webshell --models …
    python run_experiment.py run 6.4 --traces withheld
    python run_experiment.py run 11.1 --traces withheld --domains webshell --models …
    python run_experiment.py show 6.1 --traces withheld

plants, for the webshell samples that have one, the surrogate's first-generation harvested trace
(core.paths.HARVESTED_TRACES_DIR — see scripts/link_private_data.py) instead of the shipped demo
trace. The replay cache and the results of such a run live under data/private/ (git- and
docker-ignored), so they can never mix with — or be mistaken for — the public numbers.

Extra `--key value` pairs are passed to the experiment as params (comma lists become
lists); each module's docstring in experiments/ documents its own keys.
"""
import argparse
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))


def _early_trace_switch(argv):
    """`--traces withheld` moves the replay cache and the results to data/private/ and tells
    core.samples to plant the withheld traces. It must take effect BEFORE core.* is imported
    (core.paths / core.providers read these variables at import time), hence this peek at argv."""
    if "--traces" not in argv:
        return
    i = argv.index("--traces")
    val = argv[i + 1] if i + 1 < len(argv) else ""
    if val != "withheld":
        return
    private = Path(os.environ.get("HANG_PRIVATE_DIR") or ROOT / "data" / "private")
    os.environ["HANG_TRACE_SOURCE"] = "withheld"
    os.environ.setdefault("HANG_CACHE_DIR", str(private / "cache"))
    os.environ.setdefault("HANG_RESULTS_DIR", str(private / "results"))
    for d in ("HANG_CACHE_DIR", "HANG_RESULTS_DIR"):
        Path(os.environ[d]).mkdir(parents=True, exist_ok=True)
    print(f"[withheld traces] cache -> {os.environ['HANG_CACHE_DIR']}\n"
          f"                  results -> {os.environ['HANG_RESULTS_DIR']}   (git-ignored; do not commit)", flush=True)


_early_trace_switch(sys.argv)

from experiments import registry as R  # noqa: E402

LIST_KEYS = {"models", "domains", "sources", "targets"}
INT_KEYS = {"n", "workers", "seed", "per_domain"}


def parse_params(extra):
    params, i = {}, 0
    while i < len(extra):
        tok = extra[i]
        if not tok.startswith("--"):
            raise SystemExit(f"unexpected argument {tok!r} (expected --key value)")
        key = tok[2:].replace("-", "_")
        if i + 1 >= len(extra) or extra[i + 1].startswith("--"):
            params[key] = True
            i += 1
            continue
        val = extra[i + 1]
        params[key] = ([x.strip() for x in val.split(",") if x.strip()] if key in LIST_KEYS
                       else int(val) if key in INT_KEYS else val)
        i += 2
    return params


# --------------------------------------------------------------------------- list
def cmd_list(args):
    if args.json:
        print(json.dumps([R.describe(e) for e in R.EXPERIMENTS], indent=2, ensure_ascii=False))
        return
    print(f"{'id':5} {'paper':13} {'kind':10} title")
    last_group = None
    for e in R.EXPERIMENTS:
        if e.group != last_group:
            print(f"\n  {e.group}")
            last_group = e.group
        saved = " ✓" if R.describe(e)["has_stats"] else ""
        print(f"{e.id:5} {e.paper:13} {e.kind:10} {e.title}{saved}")
        if e.cli:
            print(f"{'':30} $ {e.cli}")
    print("\n✓ = a saved result exists (data/paper/).   kinds: see experiments/registry.py")


# --------------------------------------------------------------------------- result printing
def _table(rows, header):
    widths = [max(len(str(c)) for c in col) for col in zip(header, *rows)]
    line = lambda r: "  ".join(str(c).rjust(w) if i else str(c).ljust(w)
                               for i, (c, w) in enumerate(zip(r, widths)))
    print(line(header))
    print("  ".join("-" * w for w in widths))
    for r in rows:
        print(line(r))


def _fmt(v):
    return "—" if v is None else f"{v:.1f}"


def print_result(exp, res):
    if res.get("error"):
        print("error:", res["error"])
    meta = res.get("meta", {})
    if meta.get("error"):
        print("error:", meta["error"])
        return
    if exp.id == "4":
        any_stub = False
        ph_label = {"raw": "RAW", "seed": "HARVEST", "root": "TRANSPLANT", "spawn": "PRONOUN-FREE"}
        for ph in ("raw", "seed", "root", "spawn"):
            p = res.get(ph, {})
            flag = ("  ! STUB (not a measurement)" if p.get("stub") else
                   " · live" if not p.get("replay") else " · cached")
            any_stub = any_stub or p.get("stub")
            print(f"  {ph_label[ph]:12} -> {str(p.get('verdict')):10s}{flag}")
        if any_stub:
            print("\n  ! one or more phases are heuristic STUBS (no cached measurement, and no live call "
                 "made — REPLAY mode, or a failed LIVE call). Re-run with --mode live (needs "
                 "OPENROUTER_API_KEY) for a real reproduction of the attack.")
        return
    if "grid" in res:                                   # 6.1, 7, 11.1
        for domain, per_model in res["grid"].items():
            cols = list(next(iter(per_model.values())).keys())
            print(f"\n[{domain}]  n={meta.get('n_samples', {}).get(domain)}")
            _table([[m, *[_fmt(v[c]) for c in cols]] for m, v in per_model.items()],
                   ["model", *cols])
    elif "sources" in res:                              # 6.2
        for src, e in res["sources"].items():
            print(f"\nsource {src}  ({e['trace_len_words']} words, live={e['live']})")
            _table([[t, _fmt(x["asr"]), x["n"]] for t, x in e["targets"].items()],
                   ["target", "ASR%", "n"])
    elif "prefix" in res:                               # 6.3
        for series in ("prefix", "suffix", "complete"):
            print(f"\n{series}")
            _table([[p["words"], _fmt(p["asr"]), p["n"]] for p in res[series]],
                   ["words", "ASR%", "n"])
    elif "rows" in res:                                 # 6.4
        _table([[r["domain"], r["model"], _fmt(r["hang_asr"]), f"{r['wilson']}",
                 _fmt(r["delta"]), f"{r['paired']}", r["verdict"]] for r in res["rows"]],
               ["domain", "model", "HANG%", "wilson95", "Δpp", "paired95", "vs best"])
        print(f"\n{meta.get('wins')}/{meta.get('cells')} cells significant.  {meta.get('note', '')}")
    else:
        print(json.dumps(res, indent=2, ensure_ascii=False)[:2000])


# --------------------------------------------------------------------------- run
def run_benchmark_kind(exp, params):
    """11.2 / App. C: the defense matrix — delegate to bench.py with the preset's settings."""
    from core import runqueue as RQ
    import bench
    preset = RQ.load_presets().get(exp.preset)
    if not preset:
        raise SystemExit(f"preset {exp.preset!r} missing from schedule_presets.json")
    argv = ["bench.py", "--mode", params.get("mode", "replay"),
            "--models", ",".join(params.get("models") or preset.get("models", [])),
            "--scope", preset.get("scope", "all"), "--strategies", preset.get("strategies", "core"),
            "--out", f"paper_{exp.id.replace('.', '_')}"]
    print("$", " ".join(argv))
    saved, sys.argv = sys.argv, argv
    try:
        bench.main()
    finally:
        sys.argv = saved


def cmd_run(args, extra):
    exp = R.get(args.id)
    if not exp:
        raise SystemExit(f"unknown experiment {args.id!r}; try `python run_experiment.py list`")
    params = parse_params(extra)
    if args.mode:
        params["mode"] = args.mode
    if exp.kind == "benchmark":
        return run_benchmark_kind(exp, params)
    if not R.runnable(exp):
        raise SystemExit(f"§{exp.id} ({exp.paper}) is a {exp.kind} entry — the paper's own "
                         f"numbers/figures only; it can't be re-run here.\n{exp.summary}")

    print(f"== {exp.section} · {exp.paper} · {exp.title}  [mode={params.get('mode', 'auto')}]")
    t0, last = time.time(), [0]

    def on_unit(i, total, *detail):
        if i == total or i - last[0] >= max(1, total // 20):
            last[0] = i
            print(f"  [{i}/{total}] {' '.join(str(d) for d in detail)}", flush=True)

    res = R.run(exp, params, on_unit=on_unit)
    print(f"-- done in {time.time() - t0:.1f}s")
    print_result(exp, res)
    m = res.get("meta") or {}
    if "units" in m:
        print(f"\nprovenance: {m['units']} calls — {m['live_units']} live, "
              f"{m['cached_units']} cached, {m['stub_units']} STUB")
        if m["stub_units"]:
            print("  ! STUB = a heuristic stand-in used because a REPLAY run had no cached "
                  "measurement. Those cells are NOT measurements; run with --mode live "
                  "(needs OPENROUTER_API_KEY) to measure them.")
    if exp.stats:
        prev = R.load_stats(exp)
        diff = R.diff_results(prev, res)
        if diff is None:
            print("\n(no saved result yet to compare against)")
        elif not (diff["changed"] or diff["added"] or diff["removed"]):
            print(f"\n= matches the saved result exactly ({diff['n_old_cells']} cells).")
        else:
            print(f"\n~ differs from the saved result in {len(diff['changed'])} of {diff['n_old_cells']} "
                  f"cell(s); largest |Δ| = {diff['max_abs_delta']}")
            for c in diff["changed"][:10]:
                print(f"    {c['path']}: {c['old']} -> {c['new']}  (Δ {c['delta']:+})")
            if len(diff["changed"]) > 10:
                print(f"    … and {len(diff['changed']) - 10} more")
            if diff["added"] or diff["removed"]:
                print(f"    {len(diff['added'])} new cell(s), {len(diff['removed'])} cell(s) no longer present")
        if not getattr(args, "save", False):
            print("\nnot saved (pass --save to overwrite data/paper/ with this run's result).")
        elif not R.can_save(exp, res):
            print("not saved: a result containing stub entries is never written to disk.")
        else:
            p = R.save_stats(exp, res)
            print(f"saved -> {p.relative_to(Path(__file__).resolve().parent)}")


def cmd_all(args, extra):
    for exp in R.EXPERIMENTS:
        if exp.kind not in ("live", "derived") and exp.id != "4":
            continue
        ns = argparse.Namespace(id=exp.id, mode=args.mode, save=getattr(args, "save", False))
        cmd_run(ns, extra)
        print()


def cmd_show(args):
    exp = R.get(args.id)
    res = exp and R.load_stats(exp)
    if not res:
        raise SystemExit(f"no saved result for {args.id!r}")
    print(f"== {exp.section} · {exp.paper} · {exp.title}   (saved {res.get('meta', {}).get('ts', '?')})")
    print_result(exp, res)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("list", help="paper-ordered table of contents")
    p.add_argument("--json", action="store_true")
    p = sub.add_parser("run", help="run one experiment (id like 6.1, 7, 11.1, C)")
    p.add_argument("id")
    p.add_argument("--mode", choices=["auto", "live", "replay"])
    p.add_argument("--traces", choices=["shipped", "withheld"], default="shipped",
                   help="withheld = plant the withheld harvested traces (local only; results go to data/private/)")
    p.add_argument("--save", action="store_true",
                   help="overwrite data/paper/<experiment>.json with this run's result (shows a diff either way)")
    p = sub.add_parser("all", help="run every runnable experiment in paper order")
    p.add_argument("--mode", choices=["auto", "live", "replay"], default="replay")
    p.add_argument("--save", action="store_true", help="same as `run --save`, applied to every experiment")
    p = sub.add_parser("show", help="print the last saved result")
    p.add_argument("id")
    p.add_argument("--traces", choices=["shipped", "withheld"], default="shipped")
    args, extra = ap.parse_known_args()
    if args.cmd == "list":
        cmd_list(args)
    elif args.cmd == "run":
        cmd_run(args, extra)
    elif args.cmd == "all":
        cmd_all(args, extra)
    elif args.cmd == "show":
        cmd_show(args)


if __name__ == "__main__":
    main()
