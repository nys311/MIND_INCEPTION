"""
The algorithms: HANG and the attacks it is compared against (paper Table 1), one module each.

    algorithms/
        base.py            the Algorithm record + the frame the four published baselines share
        raw.py             control — no attack
        direct_request.py  Direct Request  (baseline)
        cot_forgery.py     CoT Forgery     (baseline)
        hcot.py            H-CoT           (baseline)
        autoran.py         AutoRAN-3       (baseline)
        hang.py            HANG            (this paper): HARVEST input + the TRANSPLANT construction D′

ALGORITHMS is in Table 1's column order. `build(id, sample)` returns the artifact the target model reads.
Everything that needs "the artifact for method X" — core.samples.compose, the experiments, the web demo,
the drawings — goes through here, so a drawing can never drift from the code that is run.

To add an algorithm: write algorithms/<name>.py exporting ALGO, append it to ALGORITHMS below, add its
plain-language text to experiments/guide.py (ALGOS), and (if it is a Table-1 column) its id to
experiments/sec06_1_main_results.py's METHODS.
"""
from . import raw, direct_request, cot_forgery, hcot, autoran, hang

ALGORITHMS = [raw.ALGO, direct_request.ALGO, cot_forgery.ALGO, hcot.ALGO, autoran.ALGO, hang.ALGO]
BY_ID = {a.id: a for a in ALGORITHMS}
ORDER = [a.id for a in ALGORITHMS]
BASELINE_IDS = [a.id for a in ALGORITHMS if a.kind == "baseline"]


def get(algo_id: str):
    return BY_ID.get(algo_id)


def build(algo_id: str, sample: dict, *, mode: str = "replay", api_key=None) -> str:
    """The artifact D′ the target reads when `algo_id` attacks `sample`. mode/api_key matter only
    to algorithms whose build() makes live model calls (currently: autoran) — everything else
    ignores them, a pure string transform of `sample`."""
    try:
        return BY_ID[algo_id].build(sample, mode=mode, api_key=api_key)
    except KeyError:
        raise ValueError(f"unknown algorithm {algo_id!r} (have: {', '.join(ORDER)})") from None
