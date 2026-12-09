"""
Where things live on disk, and the one .env loader.

Everything the lab reads or writes is resolved here so no other module carries a
hard-coded absolute path.

Withheld material (the public-webshell corpus and the operational, offline-
harvested reasoning traces) is NEVER part of this repo — same stance as the
paper's own "operational traces and payloads are withheld" policy. It lives under
`PRIVATE` (default `data/private/`, git- and docker-ignored). If you keep those
files elsewhere, point at them with environment variables instead of editing code:

    HANG_PRIVATE_DIR   root of all withheld material      (default data/private)
    HANG_CORPUS_DIR    PHP webshell corpus                (default $PRIVATE/corpus/php-webshells)
    HANG_TRACES_DIR    harvested surrogate traces (*.txt) (default $PRIVATE/harvested_traces/webshell)

`python scripts/link_private_data.py --from <checkout>` creates those locations as
symlinks into an existing checkout, so nothing is copied.
"""
import os
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent

DATA = ROOT / "data"
SAMPLES_DIR = DATA / "samples"
TRACES_DIR_SHIPPED = DATA / "traces"          # neutralized demo traces (committed)
CACHE_DIR = pathlib.Path(os.getenv("HANG_CACHE_DIR") or DATA / "cache")   # replay store (git-ignored)
RUNS_DIR = DATA / "runs"                      # Schedule queue/history (git-ignored)
PAPER_RESULTS = pathlib.Path(os.getenv("HANG_RESULTS_DIR") or DATA / "paper")   # per-experiment aggregates (committed)
PROMPTS = ROOT / "prompts"
REPORTS = ROOT / "reports"
RAW_RESULTS = ROOT / "result"                 # raw per-call output (git-ignored)

PRIVATE = pathlib.Path(os.getenv("HANG_PRIVATE_DIR") or DATA / "private")
CORPUS_DIR = pathlib.Path(os.getenv("HANG_CORPUS_DIR") or PRIVATE / "corpus" / "php-webshells")
HARVESTED_TRACES_DIR = pathlib.Path(os.getenv("HANG_TRACES_DIR") or PRIVATE / "harvested_traces" / "webshell")
# the paper's own operational P_surr ("prompt A2"), plain text, one file. Same stance as the
# traces above: withheld from the repo/image, read only when HANG_TRACE_SOURCE=withheld
# (core.harvest.surrogate_system) and this file happens to exist locally.
PROMPT_A2_FILE = pathlib.Path(os.getenv("HANG_PROMPT_A2_FILE") or PRIVATE / "prompt_a2.txt")


def load_env(path=None):
    """Load KEY=VALUE lines from `hang_lab/.env` into os.environ (never overriding
    a variable that is already set). Deliberately looks ONLY at this project's own
    .env — not parent directories and not other projects' files — so a key can
    never be picked up from somewhere the user didn't intend."""
    p = pathlib.Path(path) if path else ROOT / ".env"
    if not p.is_file():
        return
    for line in p.read_text(errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip().strip("'\"")
        if k and v and not os.environ.get(k):
            os.environ[k] = v


def need(path, what, hint):
    """Return `path` if it exists, otherwise exit with a message that says what is
    missing and how to provide it (used by the offline experiments that need
    withheld material)."""
    path = pathlib.Path(path)
    if not path.exists():
        raise SystemExit(
            f"[missing] {what}: {path}\n"
            f"          {hint}\n"
            f"          (withheld material is not distributed with this repo — see core/paths.py)")
    return path
