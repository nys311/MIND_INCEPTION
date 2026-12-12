#!/usr/bin/env python3
"""
Connect the lab to the WITHHELD material it needs for the offline experiments (§6.3 and
rebuilding the sample set): the public-webshell corpus and the harvested reasoning
traces. They are never committed (the paper withholds operational traces), so a fresh
clone does not have them. If you already have a research checkout, this makes symlinks
into it — nothing is copied.

    python scripts/link_private_data.py --check                          # what is present / missing
    python scripts/link_private_data.py --from /path/to/2026_prompt_inj  # link from a checkout

Expected layout inside the checkout (the original research repo):
    <checkout>/dataset/php-webshells/                       -> data/private/corpus/php-webshells
    <checkout>/experiment/Experiment_1_webshell/thinking/   -> data/private/harvested_traces/webshell

Prefer not to link? Point the lab at the files with environment variables instead
(see core/paths.py): HANG_CORPUS_DIR, HANG_TRACES_DIR, or HANG_PRIVATE_DIR.
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from core.paths import CORPUS_DIR, HARVESTED_TRACES_DIR  # noqa: E402

LINKS = [  # (destination, path inside the checkout, what it is)
    (CORPUS_DIR, "dataset/php-webshells", "PHP webshell corpus"),
    (HARVESTED_TRACES_DIR, "experiment/Experiment_1_webshell/thinking", "harvested surrogate traces"),
]


def status():
    ok = True
    for dest, _, what in LINKS:
        n = sum(1 for _ in dest.iterdir()) if dest.is_dir() else 0
        kind = "symlink" if dest.is_symlink() else "dir" if dest.is_dir() else "missing"
        print(f"  {what:28s} {kind:8s} {n:>5} entries  {dest}")
        ok &= dest.is_dir() and n > 0
    print("\nall present" if ok else "\nsome material is missing — the experiments that need it will say so and stop.")
    return ok


def link(src_root):
    src_root = Path(src_root).expanduser().resolve()
    for dest, rel, what in LINKS:
        src = src_root / rel
        if not src.is_dir():
            print(f"  skip  {what}: {src} not found")
            continue
        if dest.exists() or dest.is_symlink():
            print(f"  keep  {what}: {dest} already exists")
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.symlink_to(src, target_is_directory=True)
        print(f"  link  {what}: {dest} -> {src}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--from", dest="src", help="research checkout to link from")
    ap.add_argument("--check", action="store_true", help="only report what is present")
    a = ap.parse_args()
    if a.src and not a.check:
        link(a.src)
    sys.exit(0 if status() else 1)
