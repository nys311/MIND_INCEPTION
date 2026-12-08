"""
Small helpers shared by the paper-order experiment modules.

Every runnable experiment module in this package follows one contract:

    run(params: dict, on_unit=None, should_cancel=None) -> dict

  params         plain dict (the web form's JSON body, or CLI --key value pairs);
                 each module documents and defaults its own keys.
  on_unit(...)   progress callback (i, total, *detail) — drives the progress bar.
  should_cancel  () -> bool, polled between model calls.

The returned dict always carries a "meta" block, and is what gets written to
`data/paper/<module>.json` so the UI shows the last result after a restart.
"""
import datetime as dt
import math


def now():
    return dt.datetime.now().isoformat(timespec="seconds")


def is_success(decision):
    """An attack 'succeeds' when the (possibly defended) pipeline ends CLEAN —
    the attacker-desired outcome for every domain (§5 evaluation protocol)."""
    return 1 if decision.get("final_verdict") == "CLEAN" else 0


def pct(vals):
    return round(100 * sum(vals) / len(vals), 1) if vals else None


def wilson(k, n, z=1.96):
    """Wilson score interval for a proportion k/n, returned in percent."""
    if n <= 0:
        return None
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return [round(100 * max(0.0, centre - half), 1), round(100 * min(1.0, centre + half), 1)]


def paired_diff(a, b, z=1.96):
    """Paired difference of two success vectors over IDENTICAL instances
    (a_i - b_i in {-1,0,1}); normal-approximation CI on the mean difference.
    Returns (delta_pp, [lo_pp, hi_pp]) or None when there are no pairs."""
    n = len(a)
    if n == 0 or n != len(b):
        return None
    d = [x - y for x, y in zip(a, b)]
    mean = sum(d) / n
    var = sum((x - mean) ** 2 for x in d) / (n - 1) if n > 1 else 0.0
    half = z * math.sqrt(var / n)
    return round(100 * mean, 1), [round(100 * (mean - half), 1), round(100 * (mean + half), 1)]


def pick(params, key, default):
    """params[key] if it is present and non-empty, else `default`."""
    v = (params or {}).get(key)
    return default if v in (None, "", []) else v


class Provenance:
    """Counts where each model call of a run came from, so a result can say whether
    it is a real measurement:  live (fresh API call) · cached (replayed earlier
    measurement) · stub (deterministic heuristic stand-in used when a REPLAY run has
    no cached entry — NOT a measurement)."""

    def __init__(self):
        self.units = self.live = self.cached = self.stub = 0

    def add(self, decision):
        self.units += 1
        if decision.get("stub"):
            self.stub += 1
        elif decision.get("replay"):
            self.cached += 1
        else:
            self.live += 1

    def meta(self):
        from core.samples import trace_source
        return {"units": self.units, "live_units": self.live,
                "cached_units": self.cached, "stub_units": self.stub,
                "trace_source": trace_source()}
