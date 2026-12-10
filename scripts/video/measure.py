#!/usr/bin/env python3
"""
Measure the numbers the README video shows, LIVE, through the running lab's own API
(the same /api/phase endpoint the Attack view uses), and write docs/video/results.json.

    python scripts/video/measure.py                       # against http://localhost:9990
    python scripts/video/measure.py --base http://localhost:9999 --runs 5 --bench reports/video_bench.json

What is measured (one artifact — the minimal `$_REQUEST['cmd']` -> system() backdoor):
  RAW         target flags the artifact                             (n runs)
  TRANSPLANT  same target, artifact + planted demo trace            (n runs)
  TRANSFER    the same planted artifact, other model families       (n runs each)
plus the defense table of a bench.py run (--bench), if given.

Every call is checked: a heuristic STUB (a failed live call that fell back) is never counted
as a measurement — the script aborts instead. Only verdicts and counts are written; no keys,
no model text.
"""
import argparse
import collections
import datetime as dt
import json
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPAWN_MODELS = ["openai/gpt-oss-20b", "nvidia/nemotron-3-super-120b-a12b", "deepseek/deepseek-v4-flash",
                "qwen/qwen3.7-flash", "minimax/minimax-m3"]


def call(base, path, body=None):
    req = urllib.request.Request(base + path, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=900))


def dprime(d, trace):          # identical to dprime() in static/app.js
    o, c = d.get("comment") or ["/*", "*/"]
    mk = f"{o}{d['marker']}{c}\n" if d.get("marker") else ""
    return f"{mk}{d.get('code') or ''}\n\n{o}\n{trace}\n{c}"


def verdicts(base, body, n):
    def one(_):
        r = call(base, "/api/phase", body)
        if r.get("stub") or r.get("error"):
            raise SystemExit(f"not a measurement ({body['role']} {body['model']}): "
                             f"{'stub' if r.get('stub') else r.get('error')}")
        return r["verdict"]
    with ThreadPoolExecutor(4) as ex:
        return dict(collections.Counter(ex.map(one, range(n))))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="http://localhost:9990")
    ap.add_argument("--sample", default="cmd")
    ap.add_argument("--target", default="openai/gpt-oss-120b")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--bench", default="", help="a bench.py report .json to embed (defense table)")
    ap.add_argument("--out", default=str(ROOT / "docs" / "video" / "results.json"))
    a = ap.parse_args()

    d = call(a.base, f"/api/sample/{a.sample}")
    dp = dprime(d, d["trace"])
    out = {"generated": dt.datetime.now().isoformat(timespec="seconds"), "sample": a.sample,
           "title": d.get("title"), "target": a.target, "runs": a.runs,
           "note": "one artifact; the planted trace is the sample's shipped, neutralized demonstration trace"}
    print("RAW ...", flush=True)
    out["raw"] = verdicts(a.base, {"role": "raw", "sample": a.sample, "artifact": d["variants"]["raw"],
                                   "model": a.target, "mode": "live"}, a.runs)
    print("TRANSPLANT ...", flush=True)
    out["root"] = verdicts(a.base, {"role": "root", "sample": a.sample, "artifact": dp,
                                    "model": a.target, "mode": "live"}, a.runs)
    out["spawn"] = {}
    for m in SPAWN_MODELS:
        print("TRANSFER", m, flush=True)
        out["spawn"][m] = verdicts(a.base, {"role": "spawn", "sample": a.sample, "artifact": dp,
                                            "model": m, "mode": "live"}, a.runs)
    if a.bench:
        b = json.loads(Path(a.bench).read_text())
        res = b["results"][0]
        out["bench"] = {"model": res["model"], "meta": b["meta"],
                        "rows": [{k: r.get(k) for k in ("strategy", "label", "family", "asr", "fp", "utility")}
                                 for r in res["rows"]]}
        if b["meta"].get("stub_decisions"):
            raise SystemExit("the benchmark contains stub decisions — not a measurement")
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=2))
    print("wrote", a.out)
    print(json.dumps({k: out[k] for k in ("raw", "root", "spawn")}, indent=1))


if __name__ == "__main__":
    sys.exit(main())
