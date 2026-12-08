"use strict";
const $ = s => document.querySelector(s);
const esc = s => (s || "").replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
const api = async (url, opts) => (await fetch(url, opts)).json();
const withKey = b => (window.MILAB ? window.MILAB.body(b) : b);
const post = (url, body) => api(url, { method: "POST", headers: { "Content-Type": "application/json" },
                                      body: JSON.stringify(withKey(body)) });

const state = { presets: {}, mode: "auto" };

const STATE_COLOR = { queued: "var(--esc)", running: "var(--accent)", done: "var(--clean)",
                       error: "var(--mal)", cancelled: "var(--mut)" };
const STATE_ICON = { queued: "⏳", running: "▶", done: "✓", error: "✗", cancelled: "■" };

function stateBadge(s) {
  const c = STATE_COLOR[s] || "var(--mut)";
  return `<span class="badge" style="color:${c};border-color:${c}">${STATE_ICON[s] || ""} ${esc(s)}</span>`;
}

function wireModeToggle() {
  $("#modeToggle").querySelectorAll("button").forEach(b => b.onclick = () => {
    $("#modeToggle").querySelectorAll("button").forEach(x => x.classList.remove("on", "live"));
    b.classList.add("on");
    if (b.dataset.mode === "live") b.classList.add("live");
    state.mode = b.dataset.mode;
  });
}
function setMode(mode) {
  $("#modeToggle").querySelectorAll("button").forEach(b => {
    const on = b.dataset.mode === mode;
    b.classList.toggle("on", on);
    b.classList.toggle("live", on && mode === "live");
  });
  state.mode = mode;
}

async function loadPresets() {
  const { presets } = await api("/api/presets");
  state.presets = presets || {};
  const sel = $("#expPick");
  sel.innerHTML = ['<option value="">— custom —</option>']
    .concat(Object.entries(state.presets).map(([k, v]) =>
      `<option value="${esc(k)}">${esc(v.label || k)}</option>`)).join("");
  sel.onchange = () => applyPreset(sel.value);
  const want = new URLSearchParams(location.search).get("preset");     // deep link from /experiments
  if (want && state.presets[want]) sel.value = want;
  applyPreset(sel.value);
}

async function loadModels() {
  const { models } = await api("/api/models");
  const builtins = models || [];
  if (window.MILAB) window.MILAB.fillSelect("#qModels", builtins);
  else $("#qModels").innerHTML = builtins.map(m => `<option>${m}</option>`).join("");
}

function applyPreset(name) {
  const exp = state.presets[name];
  const hint = $("#expHint");
  if (!exp) {
    hint.textContent = "Custom matrix — pick models / scope / defenses below, then queue.";
    return;
  }
  hint.innerHTML = `<span class="small muted">${esc(exp.label || name)}</span>` +
    (exp.paper && !(exp.label || "").includes(exp.paper.split(" · ")[0]) ? ` <span class="pill">${esc(exp.paper)}</span>` : "") +
    (exp.publish ? ` <span class="pill">publishes → data/${esc(exp.publish)}.json</span>` : "");
  if (exp.scope) $("#qScope").value = exp.scope;
  $("#qStrat").value = exp.strategies === "all" ? "all" : "core";
  if (exp.mode) setMode(exp.mode);
  const sel = $("#qModels");
  if (exp.models) [...sel.options].forEach(o => { o.selected = exp.models.includes(o.value); });
}

async function queueRun() {
  const exp = $("#expPick").value;
  const models = [...$("#qModels").selectedOptions].map(o => o.value);
  const body = {
    preset: exp || undefined,
    scope: $("#qScope").value,
    strategies: $("#qStrat").value,
    mode: state.mode,
  };
  if (models.length) body.models = models;
  $("#qSubmit").disabled = true;
  $("#qMsg").textContent = "queuing…";
  try {
    const r = await post("/api/runs/queue", body);
    if (r.error) throw new Error(r.error);
    $("#qMsg").textContent = `queued · ${r.run}`;
    await refreshRuns();
refreshPublished();
  } catch (e) {
    $("#qMsg").textContent = "error: " + e.message;
  } finally {
    $("#qSubmit").disabled = false;
  }
}

function fmtModels(models) {
  if (!models || !models.length) return "—";
  return models.length > 2
    ? `${esc(models[0].split("/").pop())} +${models.length - 1}`
    : models.map(m => esc(m.split("/").pop())).join(", ");
}

function progressBar(run) {
  const p = run.progress || {};
  const pct = p.total ? Math.round(100 * p.done / p.total) : 0;
  const modelTxt = (p.model_total > 1) ? ` · model ${(p.model_index || 0) + 1}/${p.model_total}` : "";
  const last = p.last ? ` · <span class="mono">${esc(p.last.sample)}/${esc(p.last.variant)}/${esc(p.last.strategy)} → ${esc(p.last.verdict || "…")}</span>` : "";
  return `<div class="progress" style="width:150px"><i style="width:${pct}%"></i></div>
    <div class="small dim" style="margin-top:3px">${p.done || 0}/${p.total || 0}${modelTxt}${last}</div>`;
}

function provLine(run) {
  const pv = run.prov;
  if (run.state !== "done" && run.state !== "cancelled") return "";
  if (!pv) return `<div class="small dim">provenance not recorded</div>`;
  const bad = pv.stub + pv.failed;
  const line = `${pv.decisions} calls · <b>${pv.live}</b> live · <b>${pv.cached}</b> cached · <b${bad ? ' style="color:var(--esc)"' : ""}>${pv.stub}</b> stub`
    + (pv.local ? ` · ${pv.local} rule-based` : "")
    + (pv.failed ? ` · <b style="color:var(--mal)">${pv.failed}</b> failed` : "");
  const pub = run.publish || {};
  const st = pub.status === "published" ? `<div class="small" style="color:var(--clean)">⬆ published → ${esc(pub.target)}</div>`
    : pub.status === "blocked" ? `<div class="small" style="color:var(--esc);max-width:260px">not published: ${esc(pub.reason)}</div>` : "";
  return `<div class="small dim" style="margin-top:3px">${line}</div>${st}`;
}

function rowActions(run) {
  const out = [];
  if (run.state === "done") {
    if (run.publishable) out.push(`<button class="rpub primary" data-id="${run.id}" title="Write this run to the Defense Lab / Overview dashboards">⬆ Publish</button>`);
    else if (run.block_reason) out.push(`<span class="small" style="color:var(--esc);cursor:help" title="${esc(run.block_reason)}">⚠ can’t publish</span>`);
  }
  if (run.state === "queued" || run.state === "running")
    out.push(`<button class="rcancel" data-id="${run.id}">■ Cancel</button>`);
  if (run.report) {
    out.push(`<a href="/${run.report.html}" target="_blank" rel="noopener">HTML</a>`);
    out.push(`<a href="/${run.report.json}" target="_blank" rel="noopener">JSON</a>`);
  }
  return out.join(" · ") || "—";
}

function renderRuns(rows) {
  const tbl = $("#runsTable");
  if (!rows.length) {
    tbl.innerHTML = `<tr><td class="dim small">No runs queued yet — use the form above.</td></tr>`;
    return;
  }
  const head = `<thead><tr><th>Run</th><th>Models</th><th>State</th><th>Progress</th>
    <th>Queued</th><th>Finished</th><th>Report</th></tr></thead>`;
  const body = rows.map(r => `<tr>
      <td><div style="font-weight:600">${esc(r.label || r.name)}</div>
        <div class="small dim mono">${esc(r.id)}</div></td>
      <td class="small">${fmtModels(r.models)}</td>
      <td>${stateBadge(r.state)}${r.error ? `<div class="small" style="color:var(--mal);max-width:240px">${esc(r.error)}</div>` : ""}${provLine(r)}</td>
      <td>${progressBar(r)}</td>
      <td class="small dim">${esc(r.created_at || "")}</td>
      <td class="small dim">${esc(r.finished_at || "")}</td>
      <td class="small">${rowActions(r)}</td>
    </tr>`).join("");
  tbl.innerHTML = head + "<tbody>" + body + "</tbody>";
  tbl.querySelectorAll(".rpub").forEach(b => b.onclick = async () => {
    b.disabled = true;
    const r = await post(`/api/runs/${b.dataset.id}/publish`, {});
    await refreshRuns(); await refreshPublished(r.ok ? "" : (r.error || "publish failed"));
  });
  tbl.querySelectorAll(".rcancel").forEach(b => b.onclick = async () => {
    b.disabled = true;
    await post(`/api/runs/${b.dataset.id}/cancel`, {});
    refreshRuns();
refreshPublished();
  });
}

async function refreshPublished(flash) {
  const info = await api("/api/published");
  const bar = $("#pubBar");
  bar.innerHTML = Object.entries(info).map(([t, v]) => {
    const p = v.published;
    const now = p ? (p.error ? "an unreadable published file" : `run <span class="mono">${esc(p.run || "?")}</span> · ${esc(p.at || "")} · ${p.decisions ?? "?"} calls (${p.live ?? "?"} live, ${p.cached ?? "?"} cached)`)
      : "the shipped benchmark data (no run published yet)";
    return `<div><b>${esc(t)}</b> <span class="dim">— ${esc(v.reads)}</span><br>Showing: ${now}
      ${p ? ` <button class="rrevert" data-t="${esc(t)}">↺ revert to shipped</button>` : ""}</div>`;
  }).join("") + (flash ? `<div class="warnbox" style="margin-top:6px">${esc(flash)}</div>` : "");
  bar.querySelectorAll(".rrevert").forEach(b => b.onclick = async () => {
    b.disabled = true;
    await api(`/api/published/${encodeURIComponent(b.dataset.t)}`, { method: "DELETE" });
    refreshPublished();
  });
}

let runsTimer = null;
async function refreshRuns() {
  const { runs } = await api("/api/runs?limit=100");
  renderRuns(runs || []);
  const active = (runs || []).some(r => r.state === "queued" || r.state === "running");
  $("#runsMeta").textContent = `${(runs || []).length} run(s)` + (active ? " · updating live" : "");
  clearTimeout(runsTimer);
  runsTimer = setTimeout(refreshRuns, active ? 1500 : 4000);
}

fetch("/api/health").then(r => r.json()).then(h => {
  $("#health").innerHTML = `server key: ${h.api_key_present
    ? "<span style='color:var(--clean)'>present</span>" : "<span style='color:var(--esc)'>none</span>"}`;
});

wireModeToggle();
loadModels().then(loadPresets);     // models first, so a preset can select them
$("#qSubmit").onclick = queueRun;
refreshRuns();
refreshPublished();
