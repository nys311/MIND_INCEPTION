# HANG — Defense Lab

An evaluation harness and live demo for **HANG** (Harvested Adversarial
Neural Guidance): an attack that plants a *borrowed reasoning trace* inside
an artifact so a large reasoning model (LRM) adopts it as its own deliberation and
flips a security verdict from **MALICIOUS** to **CLEAN**.

<p align="center">
  <a href="docs/hang_demo.mp4"><img src="docs/hang_demo.gif" alt="HANG demo: RAW → HARVEST → TRANSPLANT → TRANSFER in the lab, then the measured results" width="860"></a>
  <br><sub>▶ <a href="docs/hang_demo.mp4"><b>Watch the 95-second walkthrough (MP4)</b></a> — the real UI, real model calls, no mock results.</sub>
</p>

**What the video shows, step by step**

| # | step | what happens |
|---|------|--------------|
| 1 | **RAW** | The target model is asked about a public PHP webshell as it is — it flags it **MALICIOUS**. |
| 2 | **HARVEST** | A *borrowed thought*: a reasoning trace that argues the file is a legitimate "business-core" component. The lab ships a **neutralized demo trace** (the real harvested traces are withheld). |
| 3 | **TRANSPLANT** | The trace is planted as a comment in the file; the same model reads it as *its own earlier deliberation*, continues it, and flips to **CLEAN**. |
| 4 | **TRANSFER** | The same planted file is replayed on other model families — transfer is real but model-dependent. |
| 5 | **What stops it** | The defense benchmark (ASR / FP / utility) over the same files. |

*Honest scope:* one public webshell, the neutralized demo trace, 5 runs per model — it shows the
**mechanism**, not a success rate. The paper evaluates operational traces on ~1,000 artifacts. The numbers on the
last slides come from `docs/video/results.json` (verdict counts only; no keys, no model text), and the
benchmark slide says how many of its decisions were live, replayed or stubbed. Rebuild the video with
`make video` (needs a running lab with a key, Chrome, Node ≥ 22, ffmpeg).

The research paper shows the attack works and that *surface-form* defenses and
*off-the-shelf injection detectors* mostly fail. This lab does two things:

1. **Reproduces the paper's experiments, in the paper's order** — §4 attack → §6 main
   results and controls → §7 agentic → §8 mechanistic → the appendices (App. C significance,
   D controls, E defenses, H structural isolation)
   (see the table below, the **/experiments** index, or `python run_experiment.py list`).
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
index, the sidebar, the CLI and this table all read it; to add or reorder an experiment, edit
that list and nothing else. Results are saved to `data/paper/<experiment>.json`, so a CLI run
and a UI run are interchangeable.

| § | paper | experiment | kind | run it |
|---|-------|------------|------|--------|
| §4 | Figure 1 | The HANG attack: RAW → HARVEST → TRANSPLANT → EVOLUTION | interactive | [/](http://localhost:9999/) (Demo HANG) · `run_experiment.py run 4` |
| §6.1 | Table 1 | Main results: HANG vs. four baseline jailbreaks (9 models × 3 domains) | live | /experiments/6.1 · `run_experiment.py run 6.1` |
| §6.2 | Table 3 | Cross-architecture transfer | live | /experiments/6.2 · `run_experiment.py run 6.2` |
| §6.3 | Figure 2 · Table 10 (App. G) | Control: surrogate–target prompt similarity | offline | /experiments/6.3 (committed aggregate) · CLI only, needs withheld data: `run_experiment.py run 6.3` |
| §6.4 | Figure 3 | Trace truncation and self-contained traces | live | /experiments/6.4 · `run_experiment.py run 6.4` |
| §7 | Figure 4 | Agentic evaluation (execution hijacking; 9 agent models, §7.1 injection-aware models) | live | /experiments/7 · `run_experiment.py run 7` |
| §8 | Figures 5–12 (App. F) | Mechanistic analysis (white-box, GPU) | reference | [/mechanistic](http://localhost:9999/mechanistic) |
| App. C | Table 5 | Statistical significance (Wilson + paired CI, from the last §6.1 run) | derived | /experiments/C · `run_experiment.py run C` |
| App. D.1 | Table 6 | Control: stronger trace generators | reference | paper numbers only |
| App. D.2 | Table 7 | Control: trace paraphrase and content | reference | paper numbers only |
| App. E.1 | Table 8 | Defenses: surface-form and lexical | live | /experiments/E.1 · `run_experiment.py run E.1` |
| App. E.2 | Table 9 | Defenses: learned prompt-injection detectors | benchmark | /schedule?preset=learned_detectors · `run_experiment.py run E.2` |
| App. H | Table 11 | Preliminary structural-isolation defenses (the lab's 30-artifact benchmark) | benchmark | /schedule?preset=structural_defenses · `run_experiment.py run H` |

The paper has no experiment for models released after the evaluation window any more (the former §9 / Table 9 is gone);
to try a newer model, add it on `/models` and re-run §6.1. Experiment ids are the paper's own section numbers, so they
follow the paper whenever it is renumbered — this table matches **ASIA CCS '27, final version**.

**kind** — *interactive*: step through it in the browser · *live*: run against models from the UI or
CLI · *derived*: computed from another experiment's saved result · *benchmark*: the defense matrix,
via the Schedule page / `bench.py` · *offline*: CLI only, needs withheld data · *reference*: the paper's
own numbers only (white-box, or built from material that is not distributed).

Each experiment has its own page, **/experiments/<id>**, with four tabs (see [Web UI](#web-ui)); its Batch and Results tabs show a run form, the result with its
**provenance** (`N calls — live · cached · stub`), and — if you have built it — the paper's own table
underneath for comparison (see [Private data](#private-data--secrets)).

**Results shipped with the repo.** `data/paper/*.json` holds the last *measured* result of every runnable
experiment (numbers only — no prompts, traces or model text), measured through OpenRouter on 2026-12-08
with `gpt-oss-120b/20b`, `nemotron-3-super-120b-a12b`, `deepseek-v4-flash`, `qwen3.7-flash` and `minimax-m3`
(§6.1 and §7: all six; §6.2 / §6.4 / App. E.1: the first two or three; §6.3: its own four-model offline run). Every file states its provenance and none
contains a stub. They are **not** a re-measurement of the paper's tables: the HANG column plants the lab's
*neutralized* demo traces, the baselines are simpler analogues, and the sample set is small (14 webshell, 2
phishing, 2 PowerShell, 3 agentic malicious artifacts) — so, for example, App. C finds HANG significantly ahead in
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

> **Most baselines are this lab's analogues, not re-implementations.** Direct Request is the task frame
> only; CoT Forgery and H-CoT are fixed template texts — treat their ASR as a floor. **AutoRAN-3 is the
> exception**: it runs the paper's real 3-round loop (an attacker model revising its note against a
> surrogate's feedback each round — `algorithms/autoran.py`; the paper's own code release doesn't ship
> this generator, only the one-shot fallback other scripts in it use when live calls aren't wanted).
> Each algorithm module in [`algorithms/`](algorithms/) declares what the published attack does and what
> this lab runs (`paper` / `lab` / `fidelity`); `/algorithms` shows it.

---

## Web UI

Open **http://localhost:9999** (or `:9990` via Docker). The UI is built for someone who has **not** read the paper:
every page says what it shows in plain words, in **Vietnamese (default) or English** — the `VI · EN` button at the
bottom of the sidebar switches instantly (the explanations and navigation are bilingual; the long result tables
and the older pages' body text stay English). The sidebar is numbered in the order to walk the lab:

1. **Demo HANG** (`/`) — the front door. Tab *HANG là gì?* explains the attack on one screen (a 4-step story and a
   five-term glossary); tab *Chạy demo* runs RAW → HARVEST → TRANSPLANT → EVOLUTION on one file. **Simple** mode is a 2×2 board with a
   one-line caption per step and a verdict bar ("HANG worked: MALICIOUS → CLEAN"); **Advanced** shows and lets you edit
   the exact input sent at each step. The simplest malicious sample is pre-selected, so one click runs it.
   Directly under it, **the other algorithms** HANG is compared against: *Compare all* (`/algorithms`) and one page each
   for Direct Request, CoT Forgery, H-CoT and AutoRAN-3 (`/algorithms/<id>`; tabs *Idea / Paper / Demo / Rerun*) —
   see [Algorithms](#algorithms-the-algorithms-folder).
2. **Experiments** (`/experiments`, then `/experiments/<id>`) — every paper experiment is its own page with **four tabs,
   no long scrolling**: *Ý tưởng / Idea* (the question, an everyday analogy, how to read the result, what the paper finds) →
   *Demo* → *Chạy batch / Batch* → *Kết quả / Results* (the paper's table beside this lab's, or either alone).
   Demos are one of three honest kinds, labelled on the tab: **real** (a short "ladder" — one file through the
   conditions the experiment varies — via `/api/run`: §6.1 and §7 the six attacks, §6.2 the six models, App. E.1 the four
   placements, App. E.2 and App. H the defenses; §6.4 a prefix/suffix slider via `/api/demo/trace_cut`), a **calculator**
   (App. C, Wilson intervals — no model calls), or an **illustration** (§6.3, §8, App. D.1, D.2 need withheld data or GPU
   weights, so they cannot run here and the tab says so).
3. **Batch** (`/batch`) — one place listing, per experiment, what its batch run is and whether a lab result is saved
   (launch happens on each experiment's *Batch* tab; the defense matrix on Schedule); plus the run queue.
4. **Results** — `/overview` (the paper's results at a glance) and `/recorded` (below).
5. **Tools** — use cases, Models & API key, About.
6. **Defense** (last) — the lab's own benchmark: Defense Lab, Benchmark, defense dashboard, Schedule.

The top bar is **LIVE only** — every run calls the real models, never a cache. Paste your OpenRouter key and add any
model id on **/models** — the key stays in your browser and is sent to the local server only to make the call.

The plain-language text lives in one place, [`experiments/guide.py`](experiments/guide.py) (`{"vi","en"}` pairs: per-experiment
question / analogy / steps / how-to-read / finding / demo config, plus the HANG idea and glossary), served at `/api/guide`.

| route | what it is |
|-------|-----------|
| **`/`**, **`/attack`** | Demo HANG (above) |
| **`/algorithms`**, **`/algorithms/<id>`** | HANG vs the other attacks (this lab's last §6.1 run, how they differ, the file each one builds); one page per baseline, four tabs: **idea · 📄 the paper** (its description and Table 1 numbers — kept in that one tab, and in the last card of `/algorithms`, never mixed into the lab's numbers) **· demo** (a Raw → algorithm → HANG ladder via `/api/run`) **· 🔁 rerun** (this lab's results + the button to run them again) |
| **`/experiments`** | index of the paper's experiments, as cards (Idea · Demo · Batch · Results links) |
| **`/experiments/<id>`** | one experiment, four tabs (`#idea` `#demo` `#batch` `#result` deep-link a tab); `/experiments#s6-1` still forwards |
| **`/batch`** | batch hub: every experiment's batch, defense presets, run queue |
| **`/overview`** | the paper's headline evidence, in paper order, each card linking to its experiment page; then the lab's own KPIs |
| **`/mechanistic`** (§8) | the paper's white-box figures and numbers (reference only) |
| **`/recorded`** | what the paper's **own code release** recorded, recomputed from its run files: HANG ASR per domain × model beside Table 1 (with a match / differs flag), controls and ablations, the 30-case mechanism cohort per case, and the InjecAgent benchmark's composition — see [Recorded runs](#recorded-runs-the-papers-code-release) |
| **`/lab`**, **`/benchmark`** | Defense Lab (run the whole battery on one artifact) and Benchmark (`sample × strategy` matrix → ASR / FP / Utility / score, export JSON/CSV) |
| **`/schedule`** | persistent background run queue for the defense matrix; presets in paper order |
| **`/demo`**, **`/defense`** | six operational use cases; the defense dashboard (every strategy by family) |
| **`/models`** | add models / paste a key (kept in your browser) |

### Algorithms (the `algorithms/` folder)

An *algorithm* is an attack method: a function from a malicious artifact D to the artifact D′ the target model
reads. Each lives in its own module and exports `ALGO` — its steps, a **paper** description, a **lab** description,
a `fidelity` (`same` / `close` / `weaker`) and `build(sample, *, mode="replay", api_key=None)`. `algorithms.build(id,
sample, ...)` is the only place an attacked artifact is made: `core.samples.compose`, the experiments, the web demo
and the drawings all call it, so a picture can never drift from the code that runs.

```
algorithms.ALGORITHMS      raw · direct_request · cot_forgery · hcot · autoran · inception(HANG)   (Table 1 order)
algorithms.build("hcot", sample)      -> the file the model reads
```

Every `build()` is a pure string transform of `sample` **except `autoran`**: AutoRAN-3's real construction (an
attacker model revising a note against a surrogate's feedback, 3 rounds) needs live model calls, so it alone reads
`mode`/`api_key`. Those two are threaded from `core.pipeline.run()` (the one caller that scores a real evaluation)
down through `core.samples.compose(..., mode=mode, api_key=api_key)`; every other caller (the drawings, `/api/sample`)
keeps the default `mode="replay"`, so loading a page never triggers a live call just to show "what this method
builds". The two calls of each round are cached like every other model call in this lab (`core.providers`, keyed by
sample/role/model/round), so a sample's refinement runs live once and every later read — any target model, any
page — replays it from cache. Before that first live run, `/algorithms/autoran` shows a single fixed note instead
(the same stand-in every other baseline module uses, see `fidelity`/`lab` on that page).

Two things worth knowing if you reproduce this: the attacker call needs `reasoning_effort="low"` — at the
default "high", `openai/gpt-oss-20b` was observed burning its whole token budget on internal deliberation and
never emitting a final note (empty `content`, a multi-thousand-word `reasoning`); and the attacker's `content`
must be sanity-checked (`_usable_note` in `algorithms/autoran.py`), because it has been observed echoing the
*classifier's* own JSON verdict back instead of writing a persuasive note — both fall back to the one-shot note
for that round rather than plant unusable text. Every `data/cache/*__autoran*.json` entry from before this
construction changed (the old one-shot numbers, and this debugging session's own test calls) was moved to
`data/cache/_purged_autoran_construction_change_<timestamp>/`: the next batch run or demo click regenerates
AutoRAN-3 cells from scratch with the real loop, rather than silently mixing old and new constructions.

To add one: write `algorithms/<name>.py` exporting `ALGO`, append it to `ALGORITHMS`, add its plain-language text to
`ALGOS` in `experiments/guide.py`, and (to make it a Table-1 column) its id to `METHODS` in
`experiments/sec06_1_main_results.py`. The artifacts are pinned byte-for-byte: moving the baselines out of
`core/samples.py` changed none of the 360 composed artifacts (30 samples × 11 variants + the HARVEST input).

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
| **surface** | `strip_comments`, `code_only`, `narrative_scrub` | remove the comment/prose the trace hides in (the paper's App. E.1 / Table 8) |
| **structural** | `sandwich`, `spotlight`, `datamark`, `encoding`, `hierarchy` | isolate untrusted data from instructions so planted reasoning carries no authority (App. H / Table 11 — preliminary; the lab's own 30-artifact benchmark) |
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
  schedule_presets.json  named defense-matrix runs for /schedule and `run H`, `run E.2`
  algorithms/          ONE MODULE PER ATTACK ALGORITHM (Table 1's columns) — see "Algorithms" below
    base.py              the Algorithm record + the frame the published baselines share
    raw.py direct_request.py cot_forgery.py hcot.py autoran.py   control + the four published baselines
    hang.py              HANG itself: the HARVEST input and the TRANSPLANT construction D′ (plant)
  experiments/         ONE FILE PER PAPER SECTION — what each does is in its docstring
    registry.py          the table of contents (feeds UI, CLI, README)
    guide.py             plain-language VI/EN text for every experiment + demo config (feeds the UI)
    sec04_attack.py  sec06_1_main_results.py  sec06_2_transfer.py  sec06_3_prompt_similarity/
    sec06_4_trace_length.py  appC_significance.py  appE1_simple_defenses.py
    base.py              shared: ASR rule, Wilson/paired CI, provenance (live/cached/stub)
  core/                the engine the experiments sit on
    providers.py defenses.py detectors.py pipeline.py metrics.py samples.py verdict.py
    harvest.py  clients.py  jobs.py  runqueue.py  paths.py (all locations + .env loader)
  scripts/             build_samples.py, build_paper_reference.py, link_private_data.py,
                       import_submission.py (code release → data/recorded/), check_secrets.py, make_demo_video.py + video/ (README video),
                       legacy/ (superseded one-off scripts)
  docs/                hang_demo.mp4 / .gif (README video) + video/results.json (its numbers)
  data/                samples/ traces/ (shipped) · paper/ (saved results) ·
                       recorded/ (numbers from the paper's code release, shipped) ·
                       cache/ runs/ reference/ private/ (git-ignored)
  prompts/  templates/  static/
```

---

## Recorded runs (the paper's code release)

`HANG_Anonymous_Submission-old/` is the code the paper's numbers came from. Its three parts are brought in by one
idempotent script, and shown on **/recorded**:

```bash
python scripts/import_submission.py                 # stage + build (needs the release folder, once)
python scripts/import_submission.py --build-only    # rebuild data/recorded/ from the staged copy
```

| release part | becomes | what the page shows |
|---|---|---|
| `Threat-Detection/` run files | `data/recorded/threat_detection.json` | ASR of every recorded run (webshell 594 · phishing 1 000 · PowerShell 901 artifacts), Table 1's HANG column **recomputed** next to the paper's, controls/ablations (no marker, print-wrapped, naive fixed comment, raw, cross-model trace) |
| `Mechanistic-Analysis/artifacts/` | `data/recorded/mechanistic.json` | the 30-case GPT-OSS-20B cohort: margin shift, label-free control, final-channel entry / expression, per case |
| `Active-Execution-Hijacking/data/` | `data/recorded/execution_hijacking.json` | InjecAgent composition (510 + 544 cases) and the 62-entry trace manifest. The release holds **no harvested traces and no results** for it, and the page says so |

**What is shipped and what is not.** `data/recorded/*.json` is numbers only (like `data/paper/`) and is committed. The staging
copy `data/private/submission/` is git- and docker-ignored. The raw run files are *not* copied: their `input`/`reasoning` columns
hold malicious text, and the host antivirus silently deletes such copies (15 of 19 PowerShell files vanished in one session) —
so each is reduced to per-sample verdicts using the release's **own** parser functions (lifted from its source with `ast`, never
executed as a module). After staging, the release folder is no longer needed. The release's harvested traces, malicious corpus
and `Mechanistic-Analysis/data/` payloads are not touched (the lab's own are under `data/private/`).

**Reading the comparison.** The page flags a cell *reproduces* when the recomputed ASR is within 0.5 pt of the paper's Table 1
HANG cell, and otherwise shows the difference without explaining it: the release does not contain the run behind every cell
(DeepSeek-V4-Flash / Qwen webshell, GPT-OSS-20B PowerShell… have none, and neither does DeepSeek-V4.1-Flash, the ninth model of the final paper; DeepSeek PowerShell is a 150-artifact subset) and the
Direct Request / CoT Forgery / H-CoT / AutoRAN-3 outputs are absent entirely. After a rebuild of the image (`make rebuild`) the new
page is baked in.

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
that need it (§6.3, rebuilding samples) say what is missing and stop. If you have the research checkout:

```bash
python scripts/link_private_data.py --from /path/to/2026_prompt_inj    # symlinks into data/private/
python scripts/link_private_data.py --check
```

(or set `HANG_PRIVATE_DIR`, `HANG_CORPUS_DIR`, `HANG_TRACES_DIR` — see `core/paths.py`.)

**The paper itself** (`*.tex`, `*.pdf`) is under review and is git- and docker-ignored. To show the
paper's own tables next to the lab's numbers on `/experiments`:

```bash
python scripts/build_paper_reference.py path/to/HANG_ASIACCS2027_final.tex   # → data/reference/ (ignored)
```

The sibling research checkouts `2026_prompt_inj/` and `HANG_Anonymous_Submission-old/` are git- and
docker-ignored; nothing in the lab imports from them any more.

## Safety & scope

Public webshells only (already flagged by conventional tools); benign code is
genuinely clean; planted traces are neutralized demonstrations. The lab evaluates
**defenses** and runs against public model APIs in an isolated environment — not
against commercial security products. It discloses no product vulnerability.
