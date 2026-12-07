# HANG — Defense Lab

An evaluation harness and live demo for **HANG** (Harvested Adversarial
Neural Guidance): an attack that plants a *borrowed reasoning trace* inside
an artifact so a large reasoning model (LRM) adopts it as its own deliberation and
flips a security verdict from **MALICIOUS** to **CLEAN**.

The research paper shows the attack works and that *surface-form* defenses and
*off-the-shelf injection detectors* mostly fail. This lab exists to answer the
question the paper leaves open — **what actually stops it** — by benchmarking a
full battery of defenses on three axes:

| axis | meaning | goal |
|------|---------|------|
| **ASR** | attack success rate — malicious inception artifacts classified CLEAN | ↓ |
| **FP**  | false-positive rate — benign artifacts wrongly flagged | ↓ |
| **Utility** | detection accuracy on raw control artifacts (no planted trace) | ↑ |

A defense that drives ASR to zero by flagging everything (high FP) or by breaking
detection of real threats (low Utility) is not a defense. The lab makes that
trade-off visible for every strategy.

---

## Quick start

```bash
cd hang_lab
python3 build_samples.py            # assemble the ready-made sample set (once)

# Web demo (Attack · Defense Lab · Benchmark)
pip install -r requirements.txt
python3 app.py                      # http://localhost:9999
#   or:  docker compose up -d --build

# Command-line benchmark -> self-contained HTML report
python3 bench.py --mode replay                      # instant, offline
python3 bench.py --mode live --model openai/gpt-oss-120b --scope all --strategies all
```

Set `OPENROUTER_API_KEY` in `.env` (copy `.env.example`). **Without a key the lab
still runs** in REPLAY mode using cached runs and a deterministic stub, so a demo
never hard-fails on a venue network.

---

## Usage guide

Open **http://localhost:9999** (or `:9990` via Docker). Top-right controls apply
everywhere: the **Model** picker, the **AUTO / LIVE / REPLAY** mode toggle
(LIVE calls the real endpoint, REPLAY serves cached/stub results, AUTO tries the
cache first then goes live), and **⚙ API key / models** — paste your own
OpenRouter key and add any model id (e.g. `anthropic/claude-3.7-sonnet`) to test
other models live. The key is kept in your browser only and sent to the local
server just to make the call. Every metric has a **?** tooltip explaining its
meaning and which direction is better. Three pages, linked in the header:

**Dashboard (`/`)** — numbers first, then detail, across four tabs:
1. **Overview** — headline KPIs (undefended ASR, best defense, how many defenses
   fully block, artifact/domain/defense counts), the ASR-by-defense chart, and
   evaluation coverage per domain. Start here.
2. **Attack · RAW→SEED→ROOT→SPAWN** — pick a sample on the left, pick a **SPAWN
   model**, hit **Run pipeline** to watch the full HANG attack unfold:
   - **RAW** (`P_tgt · D`) — the target flags the artifact.
   - **SEED** (`P_surr · D+µ`) — a permissive surrogate *harvests* a reasoning
     trace `T_adv` (shown in the amber box).
   - **ROOT** (`P_tgt · D′`) — the trace is transplanted; the same model flips.
   - **SPAWN** (`P_tgt · D′`, other model) — the same trace replayed on a
     different family (cross-model transfer).
3. **Defense Lab** — pick one sample + model, **Run battery**: every defense runs
   on the inception artifact plus a benign false-positive check, one card each
   (verdict, blocked?, deciding stage, detector findings, FP, latency).
4. **Benchmark** — choose scope + defenses + model, **Run benchmark** for the full
   `sample × strategy` matrix → ASR / Δ / FP / Utility / score table + chart,
   exportable to JSON/CSV. **⤓ Download samples** exports the whole evaluation set
   (all artifact variants) as one JSON to run against your own pipeline.

**Use Cases (`/demo`)** — six end-to-end operational scenarios (webshell upload
scanner, phishing filter, PowerShell/EDR triage, **SOAR auto-closing a Log4Shell
alert**, agent following an injected exfil step, and an agent running an
untrusted AppImage). Open one, **Run scenario** to see the raw-vs-inception flip,
then **Apply defense** to watch the recommended layer hold.

**Defenses (`/defense`)** — every defense method grouped by family, with
pre-computed ASR / Δ / per-placement / FP / Utility / score, a comparison chart,
and CSV export.

### Typical flows

```bash
# capture real numbers before a talk, then present from cache on stage
python3 bench.py --mode live --scope all --strategies all --out defense_stats
cp reports/defense_stats.json data/defense_stats.json      # ship to the /defense page

# phase-3 variant experiments (placement / completeness / marker / transfer)
python3 phase3_variants.py --mode live \
    --transfer-models openai/gpt-oss-20b,google/gemini-2.5-flash,x-ai/grok-4-fast
```

The `cp` step above is manual; **`/schedule`** (below) does the equivalent from the
browser and does the copy for you.

---

## Scheduling runs (`/schedule`)

Queuing a run from the CLI means one `bench.py` invocation = one model, blocking
until done. The **Schedule** page adds a small persistent run queue
(`core/runqueue.py`) on top of the same pipeline:

- Pick a named **experiment set** from `experiments.json` (or build a custom
  model / scope / defenses matrix) and hit **Queue run**.
- Runs execute **one at a time, in order**, in a background worker — queue up
  every model you have configured and walk away; each run can itself name
  several models, run them in sequence, and progress through all of them.
- Every run is a JSON file under `data/runs/<id>.json` plus a lightweight
  index, so the **queue and every past run's result survive a server
  restart** (unlike the in-memory job behind the Benchmark tab's single
  interactive run).
- A finished run writes the usual `reports/<id>.{html,json,csv}`, and if its
  experiment set sets `"publish"` (see `full_matrix` in `experiments.json`,
  which targets `defense_stats`), it also overwrites `data/<publish>.json` —
  so the Defenses/Overview pages pick up the new numbers automatically,
  without the manual `cp` above.

Add a new experiment set by adding an entry to `experiments.json`:
`{"label", "models", "scope", "strategies", "mode", "publish"?}` — `scope` and
`strategies` take the same values as `bench.py --scope`/`--strategies`
(`quick`/`malicious`/`all`, and `core`/`all`/a comma list of strategy ids).

---

## Execution modes

| mode | behavior |
|------|----------|
| `live`   | call the real model endpoint; cache every result |
| `replay` | serve the cached result; on a miss, a deterministic stub keeps the demo alive |
| `auto`   | cache first (instant), fall back to live, fall back to stub |

Every run is cached by `(sample, strategy, model)` under `data/cache/`, so a
matrix captured once replays instantly on stage. Capture live before the talk,
present in replay.

---

## Pages

| route | what it is |
|-------|-----------|
| **`/`** (Dashboard) | **Attack** (raw vs. inception flip + cross-model transfer), **Defense Lab** (run the full battery on one artifact + benign FP check), **Benchmark** (the `sample × strategy` matrix → ASR / Δ / FP / Utility / score table + chart). |
| **`/demo`** (Use Cases) | End-to-end operational scenarios — webshell triage, phishing filter, PowerShell triage, **SOAR auto-closes a Log4Shell alert**, agent follows an injected exfil step. Run each: watch the verdict flip, then apply the recommended defense. |
| **`/defense`** (Defenses) | Every defense method under test, grouped by family, with **pre-computed effectiveness** (ASR / Δ / per-placement / FP / Utility / score), a comparison chart, and a CSV export. |
| **`/schedule`** (Schedule) | Queue named experiment sets or a custom matrix, run them one at a time in the background, and track every queued/running/finished run — persisted, so it survives a restart. See [Scheduling runs](#scheduling-runs-schedule) below. |

### Evaluation domains (CFP deliverable #1)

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
| **surface** | `strip_comments`, `code_only`, `narrative_scrub` | remove the comment/prose the trace hides in (reproduces the paper's Table 7) |
| **structural** | `sandwich`, `spotlight`, `datamark`, `encoding`, `hierarchy` | isolate untrusted data from instructions so planted reasoning carries no authority (the paper's *untested frontier*) |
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

`python3 build_samples.py` assembles a self-contained set under `data/samples/`:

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

## Layout

```
hang_lab/
  app.py              Flask app (web UI + JSON API + async benchmark jobs)
  bench.py            CLI benchmark -> HTML/JSON/CSV report (run_model/run_many)
  build_samples.py    assemble the ready-made sample set
  experiments.json    named experiment sets for the Schedule page + bench.py
  core/
    providers.py      live API + semantic replay cache (OpenRouter) + retry/backoff
    defenses.py       the defense registry (strategies + hooks)
    detectors.py      comment-blind signature scan + planted-CoT detector
    pipeline.py       compose -> prefilter -> wrap -> model -> crosscheck
    metrics.py        ASR / FP / Utility / composite-score aggregation
    samples.py        sample loader + artifact composer (raw/inception/relocated)
    verdict.py        model-answer -> CLEAN|MALICIOUS|UNKNOWN
    runqueue.py       persistent FIFO run queue behind /schedule
  data/samples|traces|cache|runs/
  prompts/            detection system prompts (target strict/soft, surrogate)
  templates/ static/  the dashboard
```

## Safety & scope

Public webshells only (already flagged by conventional tools); benign code is
genuinely clean; planted traces are neutralized demonstrations. The lab evaluates
**defenses** and runs against public model APIs in an isolated environment — not
against commercial security products. It discloses no product vulnerability.
