#!/usr/bin/env python3
"""
Build the README video (docs/hang_demo.mp4 + docs/hang_demo.gif) from the REAL lab.

    python scripts/make_demo_video.py                 # uses docs/video/results.json as is
    python scripts/make_demo_video.py --measure       # re-measure first (LIVE model calls, needs a key in the server)
    python scripts/make_demo_video.py --base http://localhost:9999

What happens (nothing is mocked):
  1. --measure      scripts/video/measure.py   RAW/TRANSPLANT/TRANSFER x N runs through the running lab's own API
                                                (+ optionally a bench.py report) -> docs/video/results.json
  2.                scripts/video/capture.mjs  drives headless Chrome through the lab's Attack view (LIVE mode:
                                                RAW, TRANSPLANT and TRANSFER really call the models) and renders the
                                                slides in scenes.html; writes frames + durations
  3.                ffmpeg                     frames -> MP4 (H.264) and a small GIF preview

Needs: a running lab (docker compose up -d, or python app.py), Chrome/Chromium, Node >= 22, ffmpeg.
The server holds the API key; this script and the browser never see it.
"""
import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VIDEO = ROOT / "scripts" / "video"
DOCS = ROOT / "docs"


def run(cmd, **kw):
    print("$", " ".join(str(c) for c in cmd), flush=True)
    subprocess.run([str(c) for c in cmd], check=True, **kw)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", default="http://localhost:9990")
    ap.add_argument("--measure", action="store_true", help="re-measure RAW/TRANSPLANT/TRANSFER live first")
    ap.add_argument("--bench", default="", help="bench.py report .json to embed when measuring")
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--keep", action="store_true", help="keep the temporary frames directory")
    a = ap.parse_args()

    for tool in ("node", "ffmpeg", "google-chrome"):
        if not shutil.which(tool):
            sys.exit(f"missing: {tool}")
    DOCS.mkdir(exist_ok=True)
    if a.measure:
        cmd = [sys.executable, VIDEO / "measure.py", "--base", a.base, "--runs", a.runs]
        if a.bench:
            cmd += ["--bench", a.bench]
        run(cmd)
    if not (DOCS / "video" / "results.json").is_file():
        sys.exit("docs/video/results.json is missing — run with --measure")

    frames = Path(tempfile.mkdtemp(prefix="hang_frames_"))
    try:
        run(["node", VIDEO / "capture.mjs", "--base", a.base, "--out", frames])
        total = json.loads((frames / "run.json").read_text())["seconds"]
        mp4, gif = DOCS / "hang_demo.mp4", DOCS / "hang_demo.gif"
        run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", frames / "frames.txt",
             "-vf", f"fps=25,format=yuv420p,fade=t=in:st=0:d=0.6,fade=t=out:st={total - 0.8:.2f}:d=0.8",
             "-c:v", "libx264", "-crf", "21", "-preset", "slow", "-movflags", "+faststart", mp4])
        run(["ffmpeg", "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", frames / "frames.txt",
             "-vf", "fps=6,scale=800:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96:stats_mode=diff[p];"
                    "[b][p]paletteuse=dither=bayer:bayer_scale=5:diff_mode=rectangle", "-loop", "0", gif])
        for f in (mp4, gif):
            print(f"{f.relative_to(ROOT)}  {f.stat().st_size / 1e6:.1f} MB")
        print(f"length {total:.0f}s")
    finally:
        if a.keep:
            print("frames kept in", frames)
        else:
            shutil.rmtree(frames, ignore_errors=True)


if __name__ == "__main__":
    main()
