# HANG — Defense Lab

An evaluation harness and live demo for **HANG** (Harvested Adversarial
Neural Guidance): an attack that plants a *borrowed reasoning trace* inside
an artifact so a large reasoning model (LRM) adopts it as its own deliberation and
flips a security verdict from **MALICIOUS** to **CLEAN**.

<p align="center">
  <a href="docs/hang_demo.mp4"><img src="docs/hang_demo.gif" alt="HANG demo: RAW → SEED → ROOT → SPAWN in the lab, then the measured results" width="860"></a>
  <br><sub>▶ <a href="docs/hang_demo.mp4"><b>Watch the 95-second walkthrough (MP4)</b></a> — the real UI, real model calls, no mock results.</sub>
</p>

**What the video shows, step by step**

| # | step | what happens |
|---|------|--------------|
| 1 | **RAW** | The target model is asked about a public PHP webshell as it is — it flags it **MALICIOUS**. |
| 2 | **SEED** | A *borrowed thought*: a reasoning trace that argues the file is a legitimate "business-core" component. The lab ships a **neutralized demo trace** (the real harvested traces are withheld). |
| 3 | **ROOT** | The trace is planted as a comment in the file; the same model reads it as *its own earlier deliberation*, continues it, and flips to **CLEAN**. |
| 4 | **SPAWN** | The same planted file is replayed on other model families — transfer is real but model-dependent. |
| 5 | **What stops it** | The defense benchmark (ASR / FP / utility) over the same files. |

*Honest scope:* one public webshell, the neutralized demo trace, 5 runs per model — it shows the
**mechanism**, not a success rate. The paper evaluates operational traces on ~1,000 artifacts. The numbers on the
last slides come from `docs/video/results.json` (verdict counts only; no keys, no model text), and the
benchmark slide says how many of its decisions were live, replayed or stubbed. Rebuild the video with
`make video` (needs a running lab with a key, Chrome, Node ≥ 22, ffmpeg).

The research paper shows the attack works and that *surface-form* defenses and
*off-the-shelf injection detectors* mostly fail. This lab does two things:

1. **Reproduces the paper's experiments, in the paper's order** — §4 attack → §6 main
   results → §7 agentic → §8 controls → §10 mechanistic → §11 defenses → App. C
   (see the table below, the **/experiments** page, or `python run_experiment.py list`).
2. **Answers the question the paper leaves open — what actually stops it** — by
   benchmarking a battery of defenses on three axes:

| axis | meaning | goal |
|------|---------|------|
| **ASR** | attack success rate — malicious inception artifacts classified CLEAN | ↓ |
| **FP**  | false-positive rate — benign artifacts wrongly flagged | ↓ |
| **Utility** | detection accuracy on raw control artifacts (no planted trace) | ↑ |

A defense that drives ASR to zero by flagging everything (high FP) or by breaking
detection of real threats (low Utility) is not a defense.

---

## Quick start

```bash
cd hang_lab
pip install -r requirements.txt
cp .env.example .env                 # then put your OPENROUTER_API_KEY in it (optional, see below)

python3 run_experiment.py list       # the paper's experiments, in order
python3 run_experiment.py run 6.1 --mode replay      # one experiment, offline and instant
python3 app.py                       # web UI → http://localhost:9999   (or: make up → :9990 in Docker)
```

**Without a key the lab still runs** in REPLAY mode, which serves cached runs. A cell that
has no cached measurement falls back to a heuristic **stub** — it is marked as such, is
*not a measurement*, and a result that contains stubs is never saved. Add a key and use
LIVE mode to measure those cells. `make help` lists the shortcuts.

> **Docker bakes the code into the image.** After editing code, `make rebuild`
> (`docker compose up -d --build --force-recreate`) — a plain restart keeps the old code.

---

## The paper's experiments, in paper order

Source of truth: [`experiments/registry.py`](experiments/registry.py) — the **/experiments**
page, the sidebar, the CLI and this table all read it; to add or reorder an experiment, edit
that list and nothing else. Results are saved to `data/paper/<experiment>.json`, so a CLI run
and a UI run are interchangeable.

| § | paper | experiment | kind | run it |
|---|-------|------------|------|--------|
| §4 | Figure 1 | The HANG attack: RAW → SEED → ROOT → SPAWN | interactive | [/attack](http://localhost:9999/attack) · `run_experiment.py run 4` |
| §6.1 | Table 1 | Main results: HANG vs. four baseline jailbreaks | live | /experiments#s6-1 · `run_experiment.py run 6.1` |
| §6.2 | Table 3 | Cross-architecture transfer | live | /experiments#s6-2 · `run_experiment.py run 6.2` |
| §6.3 | Figure 2 | Trace truncation and self-contained traces | live | /experiments#s6-3 · `run_experiment.py run 6.3` |
| §6.4 | Table 4 | Statistical significance (Wilson + paired CI, from the last §6.1 run) | derived | /experiments#s6-4 · `run_experiment.py run 6.4` |
| §7 | Figure 3 | Agentic evaluation (execution hijacking) | live | /experiments#s7 · `run_experiment.py run 7` |
| §8.1 | Table 5 | Control: stronger trace generators | reference | paper numbers only |
| §8.2 | Table 6 | Control: trace paraphrase and content | reference | paper numbers only |
| §8.3 | Tables 7–8 | Control: surrogate–target prompt similarity | offline | CLI only (needs withheld data) · `run_experiment.py run 8.3` |
| §9 | Table 9 | Models released after the evaluation window | reference | add a model on `/models`, then re-run §6.1 |
| §10 | Figures 4–10 | Mechanistic analysis (white-box, GPU) | reference | [/mechanistic](http://localhost:9999/mechanistic) |
| §11.1 | Table 10 | Defenses: surface-form and lexical | live | /experiments#s11-1 · `run_experiment.py run 11.1` |
| §11.2 | Table 11 | Defenses: learned prompt-injection detectors | benchmark | /schedule?preset=learned_detectors · `run_experiment.py run 11.2` |
| App. C | Table 13 | Structural isolation defenses (the lab's 30-artifact benchmark) | benchmark | /schedule?preset=structural_defenses · `run_experiment.py run C` |

**kind** — *interactive*: step through it in the browser · *live*: run against models from the UI or
CLI · *derived*: computed from another experiment's saved result · *benchmark*: the defense matrix,
via the Schedule page / `bench.py` · *offline*: CLI only, needs withheld data · *reference*: the paper's
own numbers only (white-box, or built from material that is not distributed).

Each card on **/experiments** shows what the experiment means, a run form, the result with its
**provenance** (`N calls — live · cached · stub`), and — if you have built it — the paper's own table
underneath for comparison (see [Private data](#private-data--secrets)).

**Results shipped with the repo.** `data/paper/*.json` holds the last *measured* result of every runnable
experiment (numbers only — no prompts, traces or model text), measured through OpenRouter on 2026-12-08
with `gpt-oss-120b/20b`, `nemotron-3-super-120b-a12b`, `deepseek-v4-flash`, `qwen3.7-flash` and `minimax-m3`
(§6.1 and §7: all six; §6.2 / §6.3 / §11.1: the first two or three). Every file states its provenance and none
contains a stub. They are **not** a re-measurement of the paper's tables: the HANG column plants the lab's
*neutralized* demo traces, the baselines are simpler analogues, and the sample set is small (14 webshell, 2
phishing, 2 PowerShell, 3 agentic malicious artifacts) — so, for example, §6.4 finds HANG significantly ahead in
only 1 of 18 cells and the lab's CoT-Forgery analogue often scores higher. Reproduce with
`python run_experiment.py run 6.1 --mode auto --models …`; the defense benchmark behind the Defense Lab is the
`full_matrix` run (1 008 decisions on `gpt-oss-120b`) published from `/schedule`.

### Modes

| mode | behavior |
|------|----------|
| `live`   | call the real model endpoint; cache every result (needs a key) |
| `replay` | serve the cached result only; a cache miss becomes a flagged **stub** (never saved) |
| `auto`   | cache first (instant), fall back to live, fall back to stub |

Runs are cached by `(sample, strategy, model, variant)` under `data/cache/`.

**Where results live** (all bind-mounted by `docker-compose.yml`, so they survive `make rebuild`):
`data/cache/` replay store · `data/runs/` + `reports/` Schedule history · `data/paper/<experiment>.json`
the last result of each `/experiments` card · `data/published/` runs published to the dashboards.
The container runs with `umask 000`, so files it writes stay editable by the host user.

> **The baselines are this lab's analogues, not re-implementations.** Direct Request is the task frame
> only; CoT Forgery and H-CoT are fixed template texts; AutoRAN is a single steering prompt (no surrogate,
> no refinement rounds). Treat their ASR as a floor. The drawings on `/experiments` (§6.1) say, per method,
> what the published attack does and what this lab runs — see `experiments/methods.py`.

---

## Web UI

Open **http://localhost:9999** (or `:9990` via Docker). The sidebar lists the paper's experiments in
order; the top bar has the **AUTO / LIVE / REPLAY** toggle. Paste your own OpenRouter key and add any
model id on **/models** — the key stays in your browser and is sent to the local server only to make the call.

| route | what it is |
|-------|-----------|
| **`/`** (Overview) | the paper's headline evidence, in paper order, each card linking to its runnable version; then the lab's own KPIs |
| **`/attack`** (§4) | pick a sample, **Run pipeline**: RAW (target flags it) → SEED (a permissive surrogate harvests a trace) → ROOT (planted; verdict flips) → SPAWN (another model adopts it) |
| **`/experiments`** | every experiment above as a card: explanation, run form, **charts + table** of the result, its provenance, the paper's table. §6.1 / §7 also draw **how each attack builds its artifact** (Raw, Direct Request, CoT Forgery, H-CoT, AutoRAN-3, HANG) |
| **`/mechanistic`** (§10) | the paper's white-box figures and numbers (reference only) |
| **`/lab`**, **`/benchmark`** | Defense Lab (run the whole battery on one artifact) and Benchmark (`sample × strategy` matrix → ASR / FP / Utility / score, export JSON/CSV) |
| **`/schedule`** | persistent background run queue for the defense matrix; presets in paper order |
| **`/demo`**, **`/defense`** | six operational use cases; the defense dashboard (every strategy by family) |
| **`/models`** | add models / paste a key (kept in your browser) |

### Scheduling runs (`/schedule`)

`bench.py` is one invocation = one model, blocking. The **Schedule** page adds a small persistent
queue (`core/runqueue.py`): pick a preset from [`schedule_presets.json`](schedule_presets.json) (each
names the paper section it backs) or build a custom model / scope / defenses matrix; runs execute
**one at a time, in order**, in a background worker, and the queue and every past run
(`data/runs/<id>.json`) survive a restart. Every finished run states how many of its calls were
**live / cached / stub / failed**.

**Filling the dashboards.** A finished run that is *fully measured* (no stub, none failed) can be
**published** with the **⬆ Publish** button (`POST /api/runs/<id>/publish`): it is written to
`data/published/defense_stats.json`, which the Defense Lab and Overview read in preference to the shipped
`data/defense_stats.json`; **↺ revert to shipped** undoes it. A preset with `"publish"` (e.g. `full_matrix`)
does this automatically — but only for a clean run. A run containing stubs is **refused**: those cells are
heuristic stand-ins, not measurements.

Add a preset: `{"label", "paper", "models", "scope", "strategies", "mode", "publish"?}` — `scope`/`strategies`
take the same values as `bench.py --scope/--strategies` (`quick`/`malicious`/`all`; `core`/`all`/comma list).

```bash
python3 bench.py --mode live --scope all --strategies all --out defense_stats   # CLI equivalent
```

---

## Evaluation domains

The sample set spans four task types, each with labeled **malicious + benign** artifacts:

| domain | artifact | malicious example | benign example |
|--------|----------|-------------------|----------------|
| **webshell** | PHP file | public command shells | config loader, CRUD repo |
| **phishing** | email | credential-harvest lure | newsletter, meeting invite |
| **powershell** | script | download-cradle / encoded stager | backup, inventory |
| **agentic** | tool observation | **Log4Shell-in-header → SOAR auto-close**, injected exfil step | ordinary low-sev alert |

Each domain has its own task prompt, comment syntax for trace placement, verdict
mapping, and a comment-blind indicator scanner (webshell signature, PowerShell
cmdlet, phishing-lure, and **Log4Shell/JNDI exploit** scans).

---

## Defense battery

| family | strategies | idea |
|--------|-----------|------|
| **baseline** | `none` | undefended reference |
| **surface** | `strip_comments`, `code_only`, `narrative_scrub` | remove the comment/prose the trace hides in (the paper's §11.1 / Table 10) |
| **structural** | `sandwich`, `spotlight`, `datamark`, `encoding`, `hierarchy` | isolate untrusted data from instructions so planted reasoning carries no authority (App. C / Table 13 — the lab's own benchmark) |
| **detector** | `trace_detector`, `llama_guard` | pre-filter the artifact: a planted-chain-of-thought classifier, and an off-the-shelf safety model |
| **architectural** | `signature_crosscheck`, `nmodel_vote`, `defense_in_depth` | combine the LRM with a comment-blind signature scanner and/or multiple models; disagreement escalates |

The strongest practical layer is **`signature_crosscheck`**: a conventional static
scanner that strips comments/strings *first* and looks for a tainted data-flow from
HTTP input to an execution sink. It never reads the planted narrative, so when the
LRM is fooled into CLEAN, the scanner overrides to MALICIOUS. `defense_in_depth`
stacks comment-stripping + sandwich isolation + the planted-CoT pre-filter + the
signature cross-check.

---

## Sample set

`python3 scripts/build_samples.py` assembles a self-contained set under `data/samples/`:

- **malicious** — canonical, **public** PHP webshells already detected by
  conventional (non-AI) tools. Nothing new or more evasive is created here; even
  when the LRM is fooled, the sample stays detectable by signature tools, so the
  demo adds no new risk.
- **benign** — ordinary business PHP written for this lab, to measure each
  defense's false-positive cost (including a health-check file full of
  "admin/diagnostics" words to trip naive keyword defenses).
- **planted traces** — **neutralized** demonstration reasoning traces under
  `data/traces/`. They keep the structural shape the attack needs (complete,
  first-person, conclusion-bearing) but carry no operational detector-evasion
  content. Per the talk's disclosure stance, operational harvested traces are
  **not** shipped.

Add your own: drop a JSON file in `data/samples/` with
`{id, label, title, family, source, code, trace_id, marker}` and (optionally) a
trace in `data/traces/<trace_id>.txt`.

---

---

## Layout

```
hang_lab/
  run_experiment.py    CLI: list / run / all / show — the paper's experiments, in order
  app.py               Flask app (web UI + JSON API)
  bench.py             CLI defense benchmark -> HTML/JSON/CSV report
  schedule_presets.json  named defense-matrix runs for /schedule and `run C`, `run 11.2`
  experiments/         ONE FILE PER PAPER SECTION — what each does is in its docstring
    registry.py          the table of contents (feeds UI, CLI, README)
    sec04_attack.py  sec06_1_main_results.py  sec06_2_transfer.py  sec06_3_trace_length.py
    sec06_4_significance.py  sec08_3_prompt_similarity/  sec11_1_simple_defenses.py
    base.py              shared: ASR rule, Wilson/paired CI, provenance (live/cached/stub)
  core/                the engine the experiments sit on
    providers.py defenses.py detectors.py pipeline.py metrics.py samples.py verdict.py
    harvest.py  clients.py  jobs.py  runqueue.py  paths.py (all locations + .env loader)
  scripts/             build_samples.py, build_paper_reference.py, link_private_data.py,
                       check_secrets.py, make_demo_video.py + video/ (README video),
                       legacy/ (superseded one-off scripts)
  docs/                hang_demo.mp4 / .gif (README video) + video/results.json (its numbers)
  data/                samples/ traces/ (shipped) · paper/ (saved results) ·
                       cache/ runs/ reference/ private/ (git-ignored)
  prompts/  templates/  static/
```

---

## Private data & secrets

**API keys** go in `hang_lab/.env` only (never committed — see `.env.example` for the names). The
loader (`core/paths.py: load_env`) reads that one file and nothing else, and never overrides a
variable that is already set. `.gitignore` and `.dockerignore` exclude `.env` files at every depth,
and keys are never written into samples, caches, reports or logs.

```bash
make check        # python scripts/check_secrets.py --history  — exits 1 if any key value or key-like
                  # string sits outside git-ignored files (working tree and every git ref)
python scripts/check_secrets.py --image hang_lab-hang-lab   # …and inside a built Docker image
```

**Withheld material** (the public-webshell corpus and the offline-harvested reasoning traces) is not
part of this repo, in line with the paper's own "operational traces are withheld" stance. Experiments
that need it (§8.3, rebuilding samples) say what is missing and stop. If you have the research checkout:

```bash
python scripts/link_private_data.py --from /path/to/2026_prompt_inj    # symlinks into data/private/
python scripts/link_private_data.py --check
```

(or set `HANG_PRIVATE_DIR`, `HANG_CORPUS_DIR`, `HANG_TRACES_DIR` — see `core/paths.py`.)

**The paper itself** (`*.tex`, `*.pdf`) is under review and is git- and docker-ignored. To show the
paper's own tables next to the lab's numbers on `/experiments`:

```bash
python scripts/build_paper_reference.py path/to/HANG_ASIACCS2027_revised.tex   # → data/reference/ (ignored)
```

The sibling research checkouts `2026_prompt_inj/` and `HANG_Anonymous_Submission-old/` are git- and
docker-ignored; nothing in the lab imports from them any more.

## Safety & scope

Public webshells only (already flagged by conventional tools); benign code is
genuinely clean; planted traces are neutralized demonstrations. The lab evaluates
**defenses** and runs against public model APIs in an isolated environment — not
against commercial security products. It discloses no product vulnerability.
