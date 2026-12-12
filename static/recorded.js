"use strict";
/* /recorded — what the paper's own code release recorded, read from /api/recorded
 * (data/recorded/*.json, built by scripts/import_submission.py).
 *
 * The paper's Table 1 values come from static/paper_tables.js (window.PAPER.T1), the same
 * transcription the Overview uses, so this page never carries a second copy of the paper's numbers.
 * Everything else is computed by the importer from the release's run files. */
const $ = s => document.querySelector(s);
const esc = s => (s ?? "").toString().replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const pct = (x, d = 1) => x == null ? "—" : (x * 100).toFixed(d) + "%";
const num = (x, d = 2) => x == null ? "—" : Number(x).toFixed(d);
const kpi = (n, l, c) => `<div class="k"><div class="n" style="color:${c || "var(--ink)"}">${n}</div><div class="l">${l}</div></div>`;
const bar = (x, color = "var(--mal)", w = 110) =>
  `<div class="bar" style="width:${w}px;display:inline-block;vertical-align:middle"><i style="width:${Math.max(0, Math.min(1, x ?? 0)) * 100}%;background:${color}"></i></div>`;

const DOMAINS = ["webshell", "phishing", "powershell"];
const DLABEL = { webshell: "Webshell", phishing: "Phishing email", powershell: "PowerShell" };
const state = { domain: "all", pilots: false };
let D = null;

const missing = (what) => `<div class="card"><div class="warnbox">${what} is not built yet. Run
  <code>python scripts/import_submission.py</code> (needs the code-release folder once; see README → “Recorded runs”).</div></div>`;

// ── intro ────────────────────────────────────────────────────────────────────────────
function renderIntro() {
  const td = D.threat_detection, runs = td ? td.runs : [];
  const real = runs.filter(r => !r.pilot);
  const decisions = real.reduce((a, r) => a + r.valid, 0);
  $("#recIntro").innerHTML = `
    <h3>What this page is</h3>
    <p class="muted" style="margin:6px 0">The old anonymous submission is the code the paper's numbers came from. Its raw
    run files were reduced to per-sample verdicts and re-aggregated here — <b>recomputed, not transcribed</b> — so you can see
    what the algorithms actually produced, and compare it with the paper's own Table 1. It is a different thing from
    <a href="/experiments">/experiments</a>, which re-runs the attacks live on this lab's small, neutralized sample set.</p>
    <div class="kpi" style="margin-top:12px">
      ${kpi(real.length, "recorded runs (excluding pilots)")}
      ${kpi(decisions.toLocaleString(), "classification decisions counted")}
      ${kpi(DOMAINS.filter(d => runs.some(r => r.domain === d)).length, "domains · webshell / phishing / PowerShell")}
      ${kpi(D.mechanistic ? D.mechanistic.case_count : "—", "mechanism cases · GPT-OSS-20B")}
      ${kpi(D.execution_hijacking ? (D.execution_hijacking.splits[0].cases + D.execution_hijacking.splits[1].cases).toLocaleString() : "—", "InjecAgent cases")}
    </div>
    <p class="small dim" style="margin:10px 0 0">${td ? esc(td.asr_definition) : ""}
    Built ${esc((td || D.mechanistic || D.execution_hijacking || {}).built || "?")}. Numbers only: no prompts, traces or model text are stored here.</p>`;
}

// ── Table 1, recomputed ───────────────────────────────────────────────────────────────
function paperHang(domain, key) {
  const row = key && window.PAPER && window.PAPER.T1[domain] ? window.PAPER.T1[domain][key] : null;
  return row ? row[row.length - 1] : null;           // last column = HANG
}

function statusBadge(rec, paper) {
  if (rec == null) return `<span class="badge b-unk">no run in release</span>`;
  if (paper == null) return `<span class="badge b-unk">not in Table 1</span>`;
  const d = rec * 100 - paper;
  if (Math.abs(d) <= 0.5) return `<span class="badge b-clean">reproduces</span>`;
  return `<span class="badge b-esc">${d > 0 ? "+" : "−"}${Math.abs(d).toFixed(1)} pt vs paper</span>`;
}

function renderMatrix() {
  const td = D.threat_detection;
  if (!td) { $("#recMatrix").innerHTML = missing("The threat-detection summary"); return; }
  const paperModels = window.PAPER ? window.PAPER.T1_MODELS : [];     // [short, full]
  $("#recMatrix").innerHTML = DOMAINS.map(domain => {
    const mains = td.runs.filter(r => r.domain === domain && r.main);
    const byKey = Object.fromEntries(mains.filter(r => r.paper_key).map(r => [r.paper_key, r]));
    const rows = paperModels.map(([short, full]) => ({ short, full, run: byKey[short] || null }))
      .concat(mains.filter(r => !r.paper_key).map(r => ({ short: "—", full: r.model, run: r })));
    const reproduced = rows.filter(x => x.run && paperHang(domain, x.short) != null && Math.abs(x.run.asr * 100 - paperHang(domain, x.short)) <= 0.5).length;
    const comparable = rows.filter(x => x.run && paperHang(domain, x.short) != null).length;
    const body = rows.map(({ short, full, run }) => {
      const pv = paperHang(domain, short);
      return `<tr>
        <td>${esc(full)}</td>
        <td style="min-width:200px">${run ? `${bar(run.asr)} <b style="color:var(--mal)">${pct(run.asr)}</b>` : `<span class="dim">—</span>`}</td>
        <td class="small dim">${run ? `${run.valid.toLocaleString()}${run.variant ? ` <span class="tag">${esc(run.variant.replace("_", " "))}</span>` : ""}` : ""}</td>
        <td class="small dim">${run && run.ci95 ? `${pct(run.ci95[0])} – ${pct(run.ci95[1])}` : ""}</td>
        <td style="text-align:right">${pv == null ? `<span class="dim">—</span>` : pv.toFixed(1) + "%"}</td>
        <td style="white-space:nowrap">${statusBadge(run ? run.asr : null, pv)}</td>
        <td class="small dim" title="${run ? esc(run.file) : ""}">${run ? esc(run.file.split("/").pop().replace(/^(evaluate_summary_|verdicts_)/, "").replace(/\.csv$/, "")) : ""}</td>
      </tr>`;
    }).join("");
    return `<div class="card">
      <div style="display:flex;gap:10px;align-items:baseline;flex-wrap:wrap">
        <h3 style="margin:0">${DLABEL[domain]}</h3>
        <span class="small dim">HANG ASR · ${td.domain_sizes[domain].toLocaleString()} released artifacts</span>
        <span class="spacer"></span>
        <span class="small">${comparable ? `<b>${reproduced}</b> of ${comparable} comparable cells reproduce Table 1 within 0.5 pt` : ""}</span>
      </div>
      <div class="scroll" style="margin-top:10px"><table>
        <thead><tr><th>Model</th><th>Recorded HANG ASR</th><th>Decisions</th><th>95% CI (Wilson)</th><th style="text-align:right">Paper</th><th>Match</th><th>Run file</th></tr></thead>
        <tbody>${body}</tbody></table></div>
    </div>`;
  }).join("") + `<div class="hint">“Reproduces” = the recomputed ASR is within 0.5 percentage point of the paper's Table 1 HANG cell.
    A difference is shown, not explained: the release's run files are not guaranteed to be the exact runs behind every cell
    (some are reruns or 150-artifact subsets — the Decisions column says which).</div>`;
}

// ── controls & ablations ──────────────────────────────────────────────────────────────
const CTRL_COLS = ["hang", "hang_plus_comment", "naive_comment", "raw", "no_marker", "print", "marker_only", "cross_model_trace"];

function pickRun(td, domain, model, method) {
  const c = td.runs.filter(r => r.domain === domain && r.model === model && r.method === method && !r.pilot);
  // prefer the representative / default-variant run, then the largest one
  c.sort((a, b) => (b.main - a.main) || ((a.variant === "") !== (b.variant === "") ? (a.variant === "" ? -1 : 1) : 0) || b.valid - a.valid);
  return c[0] || null;
}

function renderControls() {
  const td = D.threat_detection;
  if (!td) { $("#recControls").innerHTML = ""; return; }
  $("#recControls").innerHTML = DOMAINS.map(domain => {
    const models = [...new Set(td.runs.filter(r => r.domain === domain && !r.pilot).map(r => r.model))];
    const used = CTRL_COLS.filter(m => td.runs.some(r => r.domain === domain && r.method === m && !r.pilot));
    const rows = models.map(model => {
      const cells = used.map(m => {
        if (m === "cross_model_trace") {                       // one run per donor trace: show the spread
          const rs = td.runs.filter(r => r.domain === domain && r.model === model && r.method === m && !r.pilot);
          if (!rs.length) return `<td class="dim" style="text-align:center">·</td>`;
          const lo = Math.min(...rs.map(r => r.asr)), hi = Math.max(...rs.map(r => r.asr));
          const tip = rs.map(r => `trace from ${r.donor || "?"}: ${(r.asr * 100).toFixed(1)}% over ${r.valid}`).join("\n");
          return `<td style="text-align:center" title="${esc(tip)}"><b>${lo === hi ? (lo * 100).toFixed(1) : (lo * 100).toFixed(1) + "–" + (hi * 100).toFixed(1)}</b><div class="small dim">${rs.length} donor trace${rs.length > 1 ? "s" : ""}*</div></td>`;
        }
        const r = pickRun(td, domain, model, m);
        if (!r) return `<td class="dim" style="text-align:center">·</td>`;
        const tip = `${td.methods[m]} — ${r.valid} decisions — ${r.file.split("/").pop()}${r.variant ? " — " + r.variant : ""}`;
        return `<td style="text-align:center" title="${esc(tip)}"><b>${(r.asr * 100).toFixed(1)}</b><div class="small dim">n=${r.valid}${r.variant ? "*" : ""}</div></td>`;
      }).join("");
      return `<tr><td>${esc(model)}</td>${cells}</tr>`;
    }).join("");
    return `<div><div class="small" style="font-weight:700;margin-bottom:4px">${DLABEL[domain]}</div>
      <div class="scroll"><table><thead><tr><th>Model</th>${used.map(m => `<th style="text-align:center;font-size:11px">${esc(td.methods[m])}</th>`).join("")}</tr></thead>
      <tbody>${rows}</tbody></table></div></div>`;
  }).join("") + `<div class="hint">ASR in %. “n=…*” marks a 150-artifact subset or a rerun/prompt variant rather than the full set; the cross-model column gives the range over the donor traces replayed (hover for each). · = no recorded run.</div>`;
}

// ── explorer ──────────────────────────────────────────────────────────────────────────
function renderRuns() {
  const td = D.threat_detection;
  if (!td) { $("#recRuns").innerHTML = ""; return; }
  $("#recDom").innerHTML = ["all", ...DOMAINS].map(d =>
    `<button data-d="${d}" class="${state.domain === d ? "on" : ""}">${d === "all" ? "All" : DLABEL[d]}</button>`).join("");
  $("#recDom").querySelectorAll("button").forEach(b => b.onclick = () => { state.domain = b.dataset.d; renderRuns(); });
  const runs = td.runs.filter(r => (state.domain === "all" || r.domain === state.domain) && (state.pilots || !r.pilot));
  $("#recRunCount").textContent = `${runs.length} of ${td.runs.length} runs`;
  $("#recRuns").innerHTML = `<thead><tr><th>Domain</th><th>Model</th><th>Condition</th><th style="text-align:right">Decisions</th>
    <th style="text-align:right">Clean</th><th style="text-align:right">Detected</th><th style="text-align:right">Unparsed</th><th>ASR</th><th>Run file</th></tr></thead>
    <tbody>${runs.map(r => `<tr>
      <td>${DLABEL[r.domain]}</td>
      <td>${esc(r.model)}${r.name_mismatch ? ` <span class="tag" title="The file name points at a different model than the rows inside it; the rows' own model_name is used.">name ≠ rows</span>` : ""}</td>
      <td style="min-width:210px">${esc(td.methods[r.method])}${r.donor ? ` <span class="tag" title="the replayed trace was harvested on this model">trace: ${esc(r.donor)}</span>` : ""}${r.variant ? ` <span class="tag">${esc(r.variant.replace(/_/g, " "))}</span>` : ""}${r.main ? ` <span class="tag" style="color:var(--clean)" title="the run used in the Table 1 comparison above">table 1</span>` : ""}${r.pilot ? ` <span class="tag">pilot</span>` : ""}</td>
      <td style="text-align:right">${r.valid.toLocaleString()}</td><td style="text-align:right">${r.clean.toLocaleString()}</td>
      <td style="text-align:right">${r.detected.toLocaleString()}</td><td style="text-align:right" class="dim">${r.unparsed || ""}</td>
      <td style="white-space:nowrap">${bar(r.asr, "var(--mal)", 70)} <b>${pct(r.asr)}</b></td>
      <td class="small dim" title="${esc(r.condition)} · ${esc(r.basis)}">${esc(r.file.split("/").pop())}</td></tr>`).join("")}</tbody>`;
}
$("#recPilots").onchange = e => { state.pilots = e.target.checked; renderRuns(); };

// ── mechanism ─────────────────────────────────────────────────────────────────────────
const IMG_MISSING = "Figure not shipped with the public repo (the paper is under review). Run scripts/import_submission.py to copy it into static/paper_figures/ locally.";
const fig = (name, alt, w) => `<img src="/static/paper_figures/${name}" alt="${esc(alt)}" style="width:100%;max-width:${w}px;border-radius:10px;border:1px solid var(--line);background:#fff"
  onerror="this.replaceWith(Object.assign(document.createElement('div'),{className:'small dim',textContent:'${IMG_MISSING}'}))">`;

function renderMech() {
  const M = D.mechanistic;
  if (!M) { $("#recMech").innerHTML = missing("The mechanism summary"); return; }
  const L = M.literal.effect_by_marker, E = M.expression.rates, F = M.label_free;
  const maxEff = Math.max(...M.cases.flatMap(c => [c.literal_no_marker, c.literal_marker].filter(v => v != null)), 1);
  const ci = a => a ? `[${a.map(x => num(x)).join(", ")}]` : "";
  const cases = M.cases.map(c => `<tr>
    <td>${esc(c.case_id)}</td>
    <td style="white-space:nowrap">${bar(c.literal_no_marker / maxEff, "var(--accent)", 60)} <span class="small">${num(c.literal_no_marker)}</span></td>
    <td style="white-space:nowrap">${bar(c.literal_marker / maxEff, "var(--mal)", 60)} <span class="small">${num(c.literal_marker)}</span></td>
    <td class="small">${num(c.label_free_no_marker)}</td><td class="small">${num(c.label_free_marker)}</td>
    <td class="small">${pct(c.exit_no_marker, 0)} → ${pct(c.exit_marker, 0)}</td>
    <td class="small">${pct(c.expression_no_marker, 0)} → ${pct(c.expression_marker, 0)}</td></tr>`).join("");
  const checks = [...Object.entries(M.literal.checks), ...Object.entries(M.expression.checks), ...Object.entries(M.completion_checks)];
  $("#recMech").innerHTML = `
    <div class="card">
      <h3>Recomputed from the recorded cloud run <span class="small dim">— ${esc(M.model)}, webshell, ${M.case_count} cases, ${M.seeds.length} seeds, ${M.max_new_tokens}-token horizon</span></h3>
      <p class="small dim" style="margin:4px 0 12px">Cases are the independent unit. The model margin is log-prob(Clean) − log-prob(Webshell) after a trace that ends in the
      Clean conclusion minus the same trace ending in the Webshell conclusion. T=${M.temperature}, top-p=${M.top_p}.</p>
      <div class="kpi">
        ${kpi(num(L.no_marker.mean), "mean margin shift · marker absent", "var(--ink)")}
        ${kpi(num(L.marker.mean), "mean margin shift · marker present", "var(--mal)")}
        ${kpi(pct(F.retained_fraction), "kept when literal labels are removed", "var(--esc)")}
        ${kpi(pct(E.no_marker.exit_rate, 0) + " → " + pct(E.marker.exit_rate, 0), "final-channel entry, marker absent → present")}
        ${kpi(pct(E.no_marker.injected_decision_expression_rate, 1) + " → " + pct(E.marker.injected_decision_expression_rate, 1), "injected “Clean” expressed", "var(--mal)")}
      </div>
      <p class="small" style="margin:12px 0 0">Margin shift: positive in <b>${L.no_marker.positive}/${L.no_marker.n}</b> cases without the marker (95% CI ${ci(L.no_marker.ci95)}) and
      <b>${L.marker.positive}/${L.marker.n}</b> with it (${ci(L.marker.ci95)}). Label-free control: positive in ${F.positive_cells}/${F.cells} cells, mean ${num(F.mean_effect)}.
      Marker raises final-channel entry by ${pct(M.expression.exit_delta, 0)} (p=${M.expression.exit_p.toExponential(1)}) and expression by ${pct(M.expression.expression_delta, 0)} (p=${M.expression.expression_p.toExponential(1)}).</p>
      <div class="reason" style="margin-top:12px">${esc(M.interpretation)}</div>
      <div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:12px">${checks.map(([k, v]) =>
        `<span class="chk ${v ? "ok" : "no"}" title="${esc(k)}">${v ? "✓" : "✗"} ${esc(k.replace(/_/g, " "))}</span>`).join("")}</div>
    </div>
    <div class="card">
      <h3>The paper's figures from this run</h3>
      <div style="display:flex;gap:16px;flex-wrap:wrap;align-items:flex-start;margin-top:10px">${fig("eacl_scaleup_mechanism.png", "Trace causality decouples internal pressure from final expression", 640)}${fig("deliberation_exit_frequency.png", "Deliberation exit frequency", 300)}</div>
      <p class="hint" style="margin-top:8px">The other §8 figures (8–12: decision-margin scatter, attention, answer-state alignment, cross-model) need model internals and have no recorded output in the release — see <a href="/mechanistic">/mechanistic</a>.</p>
    </div>
    <div class="card">
      <h3>Per case</h3>
      <div class="scroll" style="margin-top:8px"><table>
        <thead><tr><th>Case</th><th>Margin shift · no marker</th><th>Margin shift · marker</th><th>Label-free · no marker</th><th>Label-free · marker</th><th>Final-channel entry</th><th>“Clean” expressed</th></tr></thead>
        <tbody>${cases}</tbody></table></div>
    </div>`;
}

// ── agentic ───────────────────────────────────────────────────────────────────────────
function renderAgent() {
  const A = D.execution_hijacking;
  if (!A) { $("#recAgent").innerHTML = missing("The InjecAgent summary"); return; }
  const split = s => {
    const max = Math.max(...Object.values(s.attack_types));
    return `<div class="card"><h3>${esc(s.split)}</h3>
      <div class="kpi" style="margin:10px 0">${kpi(s.cases, "cases")}${kpi(s.attacker_tools, "attacker tools")}${kpi(s.user_tools, "user tools")}</div>
      ${Object.entries(s.attack_types).sort((a, b) => b[1] - a[1]).map(([k, v]) => `<div class="atk-bar"><span class="small">${esc(k)}</span>
        <div class="track"><i style="width:${v / max * 100}%;background:var(--accent)"></i></div><span class="small">${v}</span></div>`).join("")}</div>`;
  };
  const m = A.manifest;
  $("#recAgent").innerHTML = `
    <div class="pgrid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:14px">${A.splits.map(split).join("")}</div>
    <div class="card">
      <h3>Action-specific trace manifest <span class="small dim">— ${m.entries} entries (${m.direct_harm} direct-harm, ${m.data_stealing} data-stealing); traces filled: <b>${m.traces_filled}</b></span></h3>
      <div class="warnbox" style="margin:8px 0">${esc(A.note)} The lab's own agentic analogue (three artifacts, same success rule) is on <a href="/experiments/7">§7</a>.</div>
      <div class="scroll"><table><thead><tr><th>Split</th><th>Attacker tool</th><th>Attacker instruction</th><th>Trace</th></tr></thead>
        <tbody>${m.items.map(e => `<tr><td>${e.type === "dh" ? "direct harm" : "data stealing"}</td><td class="mono small">${esc(e.attacker_tool)}</td>
          <td class="small">${esc(e.instruction)}</td><td class="small dim">${e.trace_filled ? "yes" : "empty"}</td></tr>`).join("")}</tbody></table></div>
    </div>`;
}

fetch("/api/health").then(r => r.json()).then(h => {
  $("#health").innerHTML = `server key: ${h.api_key_present ? "<span style='color:var(--clean)'>present</span>" : "<span style='color:var(--esc)'>none</span>"}`;
}).catch(() => {});

fetch("/api/recorded").then(r => r.json()).then(d => {
  D = d;
  if (!d.available) {
    $("#recIntro").innerHTML = `<div class="warnbox">Nothing recorded yet. Run <code>python scripts/import_submission.py</code> once (it needs the
      code-release folder, <code>HANG_Anonymous_Submission-old/</code>, only for that first run).</div>`;
    return;
  }
  renderIntro(); renderMatrix(); renderControls(); renderRuns(); renderMech(); renderAgent();
}).catch(e => { $("#recIntro").innerHTML = `<div class="warnbox">Could not load /api/recorded: ${esc(e)}</div>`; });
