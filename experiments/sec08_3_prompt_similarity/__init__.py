"""
§8.3 Control: surrogate–target prompt similarity — paper Tables 7–8.

Does the surrogate prompt P_surr's textual closeness to the target's own prompt
P_tgt explain the attack's success, or only how easy a trace is to harvest?

    transplant.py     take traces harvested under each P_surr variant and plant them,
                      unchanged, into a real target under the real P_tgt (Table 7)
    trace_content.py  measure what differs in the traces themselves (Table 8)
    summarize.py      aggregate the raw per-call CSVs into data/paper/*.json

OFFLINE experiment: it needs the withheld, offline-harvested traces and the webshell
corpus (core/paths.py), so the UI only shows the committed aggregate. `run()` below
makes it callable like every other experiment (`python run_experiment.py run 8.3`).

params (same as transplant.py's flags):  domain, model, n, workers, seed
"""


def run(params, on_unit=None, should_cancel=None):
    import sys
    from . import transplant, summarize

    argv = ["transplant"]
    for key in ("domain", "model", "n", "workers", "seed", "out"):
        v = (params or {}).get(key)
        if v not in (None, ""):
            argv += [f"--{key}", str(v)]
    saved, sys.argv = sys.argv, argv
    try:
        transplant.main()
    finally:
        sys.argv = saved
    summarize.main()
    return {"meta": {"note": "raw per-call output is in result/psurr_ptgt/; "
                             "aggregate written to data/paper/sec08_3_prompt_similarity.json"}}
