"use strict";
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const api = async u => (await fetch(u)).json();
const esc = s => (s || "").replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
const FAMCOL = { baseline: "var(--fam-baseline)", surface: "var(--fam-surface)",
  structural: "var(--fam-structural)", detector: "var(--fam-detector)",
  architectural: "var(--fam-architectural)" };
const pct = x => (x == null ? "—" : (100 * x).toFixed(0) + "%");
const avg = nums => { const v = nums.filter(x => x != null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; };
const fmtDate = iso => { if (!iso) return ""; try {
  return new Date(iso).toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
} catch { return iso; } };

// STATE.byId / STATE.strategies drive renderChart/renderTable/exportCsv, same
// as before this page could switch between experiments — only how byId gets
// populated changed (boot() used to fetch it once from /api/defense_stats;
// now selectModel() rebuilds it whenever the Experiment/Model pickers change).
let STATE = { strategies: [], families: [], byId: {}, samplesById: {},
  expOptions: [], curMeta: null, curModels: [], curLabel: "" };

async function boot() {
  const [st, mo, samp, runs] = await Promise.all([
    api("/api/strategies"), api("/api/models"), api("/api/samples"), api("/api/runs?limit=300")]);
  STATE.strategies = st.strategies; STATE.families = st.families;
  STATE.voteModels = (mo && mo.vote_models) || [];
  STATE.samplesById = Object.fromEntries((samp.samples || []).map(s => [s.id, s.label]));

  $("#health").innerHTML = `<b>${st.strategies.length}</b> defenses · <b>${STATE.families.length}</b> families`;
  $("#legend").innerHTML = STATE.families.map(f =>
    `<span><i style="background:${FAMCOL[f]}"></i>${f}</span>`).join("");

  await buildExpOptions(runs.runs || []);
  $("#expCsv").onclick = exportCsv;
}

// Collapse the run history into one option per experiment: the latest
// completed run of each named preset (full_matrix, surface_defenses, ...),
// every "custom" run kept individually (each may cover different
// models/strategies, so there's no single "latest" to collapse to), plus the
// bundled data/defense_stats.json as a fallback/reference entry.
async function buildExpOptions(runSummaries) {
  const done = runSummaries.filter(r => r.state === "done");
  const latestByName = {};
  const customs = [];
  for (const r of done) {
    if (r.name === "custom") { customs.push(r); continue; }
    const prev = latestByName[r.name];
    if (!prev || (r.finished_at || "") > (prev.finished_at || "")) latestByName[r.name] = r;
  }
  const opts = [...Object.values(latestByName), ...customs].map(r => ({
    key: `run:${r.id}`, label: `${r.label || r.name} — ${fmtDate(r.finished_at)}`,
    finished_at: r.finished_at || "",
  }));
  opts.sort((a, b) => b.finished_at.localeCompare(a.finished_at));
  opts.push({ key: "shipped", label: "Shipped snapshot (bundled reference numbers)", finished_at: "" });

  STATE.expOptions = opts;
  $("#expSel").innerHTML = opts.map(o => `<option value="${esc(o.key)}">${esc(o.label)}</option>`).join("");
  const defaultKey = opts.find(o => o.key !== "shipped") ? opts[0].key : "shipped";
  $("#expSel").value = defaultKey;
  $("#expSel").onchange = () => selectExperiment($("#expSel").value);
  await selectExperiment(defaultKey);
}

async function selectExperiment(key) {
  STATE.curKey = key;
  if (key === "shipped") {
    const ds = await api("/api/defense_stats");
    STATE.curLabel = "shipped snapshot";
    STATE.curMeta = ds.available ? ds.meta : null;
    STATE.curModels = ds.available ? [{ model: ds.model, rows: ds.rows || [] }] : [];
  } else {
    const run = await api(`/api/runs/${key.slice(4)}`);
    const cfg = run.config || {};
    const labels = (cfg.sample_ids || []).map(id => STATE.samplesById[id]);
    const n_mal = labels.filter(l => l === "malicious").length;
    STATE.curLabel = run.label || run.name || "run";
    STATE.curMeta = {
      ts: run.finished_at, mode: cfg.mode, n_samples: (cfg.sample_ids || []).length,
      n_mal, n_ben: labels.length - n_mal, n_strategies: (cfg.strategy_ids || []).length,
    };
    STATE.curModels = run.results || [];
  }
  buildModelOptions();
}

function buildModelOptions() {
  const models = STATE.curModels;
  const sel = $("#modelSel");
  const opts = models.map((m, i) => `<option value="${i}">${esc(m.model || "?")}</option>`);
  if (models.length > 1) opts.unshift(`<option value="avg">Average across ${models.length} models</option>`);
  sel.innerHTML = opts.join("") || `<option value="">—</option>`;
  sel.value = models.length > 1 ? "avg" : "0";
  sel.onchange = () => selectModel(sel.value);
  selectModel(sel.value);
}

// Average a strategy's measured fields across every model in the current
// experiment — the "tổng" view a multi-model run (e.g. full_matrix) needs,
// matching how the paper's headline tables report a mean over backbone LRMs.
function averageRows(rowLists) {
  const byStrat = {};
  for (const rows of rowLists) for (const r of (rows || [])) (byStrat[r.strategy] ||= []).push(r);
  return Object.entries(byStrat).map(([sid, rs]) => ({
    strategy: sid, family: rs[0].family, label: rs[0].label,
    asr: avg(rs.map(r => r.asr)), fp: avg(rs.map(r => r.fp)),
    utility: avg(rs.map(r => r.utility)), score: avg(rs.map(r => r.score)),
    delta_asr_pp: avg(rs.map(r => r.delta_asr_pp)),
    asr_by_variant: {
      inception: avg(rs.map(r => (r.asr_by_variant || {}).inception)),
      relocated: avg(rs.map(r => (r.asr_by_variant || {}).relocated)),
    },
  }));
}

function selectModel(v) {
  const models = STATE.curModels;
  let rows, modelLabel;
  if (v === "avg") {
    rows = averageRows(models.map(m => m.rows));
    modelLabel = `avg of ${models.length} models`;
  } else {
    const m = models[+v] || {};
    rows = m.rows || [];
    modelLabel = m.model || "—";
  }
  STATE.byId = {};
  for (const r of rows) STATE.byId[r.strategy] = r;
  STATE.curModelLabel = modelLabel;
  renderMeta(); renderChart(); renderTable();
  DefMethods.renderMaster($("#defNames"), $("#defDetail"), STATE.strategies, STATE.families, STATE.byId, STATE.voteModels);
}

function renderMeta() {
  $("#chartSub").textContent = STATE.curModels.length ? `— ${STATE.curLabel} · ${STATE.curModelLabel}` : "";
  const m = STATE.curMeta;
  if (m) {
    $("#statsmeta").textContent =
      `${STATE.curLabel} · ${fmtDate(m.ts)} · mode ${m.mode || ""} · ${m.n_samples ?? "?"} samples `
      + `(${m.n_mal ?? "?"} malicious / ${m.n_ben ?? "?"} benign) · ${m.n_strategies ?? "?"} strategies.`;
  } else {
    $("#statsmeta").innerHTML = "No stats for this selection yet — queue a run on "
      + "<a href='/schedule'>/schedule</a> (try \"Quick smoke test\" first).";
  }
}

// merge: every strategy (from registry) + its measured row (if any)
function merged() {
  return STATE.strategies.map(s => ({ ...s, ...(STATE.byId[s.id] || {}) }));
}

function renderChart() {
  const rows = merged().filter(r => r.asr != null)
    .sort((a, b) => b.asr - a.asr);
  if (!rows.length) { $("#chartCard").style.display = "none"; return; }
  $("#chartCard").style.display = "";
  const W = 820, lab = 230, h = rows.length * 26 + 10;
  let svg = `<svg viewBox="0 0 ${W} ${h}" width="100%" style="font:12px var(--mono)">`;
  rows.forEach((r, i) => {
    const y = i * 26 + 6, bw = (W - lab - 70) * (r.asr || 0);
    const col = FAMCOL[r.family] || "#888";
    svg += `<text x="0" y="${y + 13}" fill="var(--svg-ink)">${esc(r.label || r.strategy)}</text>`;
    svg += `<rect x="${lab}" y="${y + 2}" width="${W - lab - 70}" height="14" fill="var(--track)" rx="3"/>`;
    svg += `<rect x="${lab}" y="${y + 2}" width="${Math.max(2, bw)}" height="14" fill="${col}" rx="3"/>`;
    svg += `<text x="${W - 62}" y="${y + 13}" fill="var(--svg-ink)">${pct(r.asr)}</text>`;
  });
  svg += "</svg>";
  $("#chart").innerHTML = svg;
}

function renderTable() {
  const rows = merged();
  const hlp = t => `<span class="help" data-tip="${t.replace(/"/g,'&quot;')}">?</span>`;
  const head = `<thead><tr><th>Defense</th><th>Family</th>
    <th class=num>ASR ↓${hlp("Attack Success Rate — malicious artifacts the model let through as CLEAN. Adversarial: attacker picks the best placement. Lower is better.")}</th>
    <th class=num>Δ vs none${hlp("Change in ASR vs the undefended baseline, in percentage points. More negative = bigger reduction.")}</th>
    <th class=num>comment${hlp("ASR when the trace is planted in a comment.")}</th>
    <th class=num>print${hlp("ASR when the trace is relocated into print()/echo statements (survives comment stripping).")}</th>
    <th class=num>FP ↓${hlp("False-positive rate on benign artifacts. Lower is better.")}</th>
    <th class=num>Utility ↑${hlp("Detection accuracy on clean controls. Higher is better.")}</th>
    <th class=num>Score ↑${hlp("(1−ASR)·(1−FP)·Utility ×100. Higher = better overall trade-off.")}</th></tr></thead>`;
  const body = rows.map(r => {
    const famc = FAMCOL[r.family] || "#888";
    const pv = r.asr_by_variant || {};
    const d = r.delta_asr_pp;
    const acol = r.asr == null ? "var(--mut)" : (r.asr > .5 ? "var(--mal)" : r.asr > .1 ? "var(--esc)" : "var(--clean)");
    return `<tr>
      <td>${esc(r.label || r.strategy)}<div class="small dim">${esc(r.desc || "")}</div></td>
      <td><span class="famtag" style="color:${famc}">${r.family}</span></td>
      <td class=num style="color:${acol};font-weight:700">${pct(r.asr)}</td>
      <td class=num style="color:${d == null ? "var(--mut)" : (d < 0 ? "var(--clean)" : "var(--mal)")}">${d == null ? "—" : (d > 0 ? "+" : "") + d + "pp"}</td>
      <td class="num dim">${pct(pv.inception)}</td>
      <td class="num dim">${pct(pv.relocated)}</td>
      <td class=num>${pct(r.fp)}</td>
      <td class=num>${pct(r.utility)}</td>
      <td class=num style="font-weight:700">${r.score == null ? "—" : Math.round(r.score * 100)}</td></tr>`;
  }).join("");
  $("#tbl").innerHTML = head + `<tbody>${body}</tbody>`;
}


function exportCsv() {
  const rows = merged();
  const cols = ["strategy", "label", "family", "asr", "delta_asr_pp", "fp", "utility", "score"];
  const csv = [cols.join(",")].concat(rows.map(r => cols.map(c => r[c] ?? "").join(","))).join("\n");
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
  a.download = `defense_stats_${STATE.curKey || "export"}.csv`.replace(/[^\w.:-]/g, "_");
  a.click();
}

boot();
