#!/usr/bin/env python3
"""
Look for API keys where they must not be. Prints LOCATIONS and fingerprints only —
never a secret value — and exits 1 if anything is found, so it can gate a commit/push.

    python scripts/check_secrets.py                 # working tree: tracked + untracked-not-ignored files
    python scripts/check_secrets.py --history       # + every blob in every git ref
    python scripts/check_secrets.py --image hang_lab-hang-lab   # + the files baked into a Docker image

How it works
  1. Real secret values are collected from every .env* file under the repo (the files
     that are *supposed* to hold keys) — so a key that leaks anywhere else is found by
     its exact value, whatever its format.
  2. A pattern pass catches keys that are not in any .env (OpenRouter/OpenAI/Anthropic/
     Google/xAI/Groq/HF/GitHub/AWS keys, PEM private keys, JWTs, `API_KEY = "<long>"`).
  3. Files that git ignores are NOT searched (that is what ignoring is for) — but with
     --image the image's filesystem is, because an image is a distribution artifact.
"""
import argparse
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

PATTERNS = {
    "openrouter": r"sk-or-v1-[A-Za-z0-9]{20,}",
    "openai/anthropic-style": r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{24,}",
    "google": r"AIza[0-9A-Za-z_\-]{30,}",
    "xai": r"\bxai-[A-Za-z0-9]{20,}",
    "groq": r"\bgsk_[A-Za-z0-9]{20,}",
    "huggingface": r"\bhf_[A-Za-z0-9]{20,}",
    "github": r"\bgh[pousr]_[A-Za-z0-9]{30,}",
    "aws": r"\bAKIA[0-9A-Z]{16}\b",
    "private-key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "jwt": r"\beyJ[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{10,}\.",
    "assignment": r"(?i)\b[A-Z0-9_]*(?:API[_-]?KEY|SECRET|TOKEN|PASSWD|PASSWORD)\b[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9_\-\./+]{20,}",
}
PAT = {k: re.compile(v) for k, v in PATTERNS.items()}
BENIGN = re.compile(r"(?i)(your[-_]?key|xxxx|example|placeholder|<[^>]+>|\$\{?[A-Z_]+\}?|os\.getenv|environ|\.\.\.|REDACTED)")
SKIP_PARTS = {".git", ".venv", "venv", "node_modules", "__pycache__"}


def sh(*args, **kw):
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, errors="replace", **kw).stdout


def fp(v):
    return hashlib.sha256(v.encode()).hexdigest()[:8]


def is_text(b):
    return b"\0" not in b[:4096]


def collect_secrets():
    """{value: (variable, file)} from every real .env* file (not .env.example)."""
    out, files = {}, []
    for p in ROOT.rglob(".env*"):
        if not p.is_file() or p.name == ".env.example" or SKIP_PARTS & set(p.parts):
            continue
        files.append(p)
        for line in p.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            v = v.strip().strip("'\"")
            if len(v) >= 8 and re.search(r"KEY|TOKEN|SECRET|PASS|AUTH", k, re.I):
                out[v] = (k.strip(), str(p.relative_to(ROOT)))
    return out, files


def scan_text(label, text, secrets, hits):
    for i, line in enumerate(text.splitlines(), 1):
        for v, (k, _) in secrets.items():
            if v in line:
                hits.append(f"{label}:{i}  exact value of {k} (fp={fp(v)})")
        for name, rx in PAT.items():
            m = rx.search(line)
            if m and not BENIGN.search(m.group(0)):
                hits.append(f"{label}:{i}  pattern {name} (len={len(m.group(0))})")


def scan_worktree(secrets):
    files = sh("git", "ls-files", "-co", "--exclude-standard").splitlines()
    hits = []
    for rel in files:
        p = ROOT / rel
        if p.is_file() and p.stat().st_size <= 8_000_000:
            b = p.read_bytes()
            if is_text(b):
                scan_text(rel, b.decode("utf-8", "replace"), secrets, hits)
    print(f"[worktree] {len(files)} git-visible files (tracked + untracked-not-ignored)")
    return hits


def scan_history(secrets):
    objs = {}
    for ln in sh("git", "rev-list", "--all", "--objects").splitlines():
        parts = ln.split(" ", 1)
        if len(parts) == 2:
            objs.setdefault(parts[0], parts[1])
    meta = subprocess.run(["git", "cat-file", "--batch-check=%(objectname) %(objecttype) %(objectsize)"], cwd=ROOT,
                          input="\n".join(objs), capture_output=True, text=True).stdout.splitlines()
    hits, n = [], 0
    for ln in meta:
        sha, typ, size = ln.split()
        if typ != "blob" or int(size) > 8_000_000:
            continue
        n += 1
        b = subprocess.run(["git", "cat-file", "blob", sha], cwd=ROOT, capture_output=True).stdout
        if is_text(b):
            local = []
            scan_text(f"{objs[sha]} (blob {sha[:8]})", b.decode("utf-8", "replace"), secrets, local)
            hits += local
    ever = sorted(set(sh("git", "log", "--all", "--name-only", "--format=", "--", "*.env", ".env", "**/.env").split()))
    print(f"[history] {n} distinct blobs; .env paths ever committed: {ever or 'none'}")
    return hits + [f"{p}  an env file was committed at some point" for p in ever]


def scan_image(image, secrets):
    """Files baked into the image: env files, the ignored sibling checkouts, and any key value."""
    hits = []
    paths = subprocess.run(
        ["docker", "run", "--rm", "--entrypoint", "find", image, "/app", "-name", ".env*", "-o", "-name", "*.pem",
         "-o", "-name", "*.key", "-o", "-name", "2026_prompt_inj", "-o", "-name", "HANG_Anonymous_Submission-old",
         "-o", "-name", "paper_tables.json", "-o", "-name", "*.tex"],
        capture_output=True, text=True)
    if paths.returncode:
        print(f"[image] cannot inspect {image}: {paths.stderr.strip()[:200]}")
        return [f"image {image} could not be inspected"]
    for p in paths.stdout.split():
        if not p.endswith(".env.example"):
            hits.append(f"{p}  present in image {image}")
    if secrets:
        r = subprocess.run(["docker", "run", "--rm", "-i", "--entrypoint", "grep", image, "-rlIF", "-f", "-", "/app", "/root", "/etc"],
                           input="\n".join(secrets), capture_output=True, text=True)
        hits += [f"{p}  contains a real key value (image {image})" for p in r.stdout.split()]
    print(f"[image] {image}: filesystem checked")
    return hits


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--history", action="store_true", help="also scan every blob of every git ref")
    ap.add_argument("--image", help="also scan this Docker image's filesystem")
    args = ap.parse_args()

    secrets, env_files = collect_secrets()
    print(f"[env] {len(env_files)} env file(s) with {len(secrets)} secret value(s) to look for:")
    for v, (k, f) in secrets.items():
        ign = subprocess.run(["git", "check-ignore", "-q", f], cwd=ROOT).returncode == 0
        print(f"      {k:30s} {f:34s} fp={fp(v)}  {'git-ignored' if ign else 'NOT IGNORED !'}")
    hits = scan_worktree(secrets)
    if args.history:
        hits += scan_history(secrets)
    if args.image:
        hits += scan_image(args.image, secrets)
    print()
    for h in hits:
        print("  HIT", h)
    print(f"{'FOUND ' + str(len(hits)) + ' problem(s)' if hits else 'clean — no key material outside git-ignored files'}")
    sys.exit(1 if hits else 0)


if __name__ == "__main__":
    main()
