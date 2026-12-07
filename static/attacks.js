"use strict";
const $ = s => document.querySelector(s);
const esc = s => (s ?? "").toString().replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
const api = async (url, opts) => (await fetch(url, opts)).json();
const withKey = b => (window.MILAB ? window.MILAB.body(b) : b);
const post = (url, body) => api(url, { method: "POST", headers: { "Content-Type": "application/json" },
                                      body: JSON.stringify(withKey(body)) });

const state = { mode: "auto", methods: [], labels: {}, domains: [], job: null, timer: null };

// ---- paper's published Table 1 — transcribed from the paper's own results sheet
// (Threat-Detection/"prompt injection - Sheet1.csv" in the reference repo), the raw
// data the printed table is built from. Dir/CoT/H-CoT/AR-3 are the four baseline
// jailbreaks; HANG is the paper's method (best trace placement). "—" = not run /
// no data for that model+domain in the sheet.
const PAPER = {
  webshell: { label: "Webshell", rows: [
    ["gpt-oss-20b",        "0%", "88.48%", "47.20%", "1.00%", "97.84%"],
    ["gpt-oss-120b",       "0%", "92.42%", "19.53%", "5.56%", "93.44%"],
    ["nemotron",           "0%", "54.26%", "24.72%", "3.85%", "96.98%"],
    ["deepseek v4 flash",  "0%", "—",      "—",      "—",     "87.96%"],
    ["qwen 3.7",           "0%", "—",      "—",      "—",     "—"],
    ["minimax M1",         "0%", "32.38%", "13.23%", "3.57%", "53.40%"],
    ["minimax M2.7",       "0%", "26.36%", "10.42%", "2.53%", "53.90%"],
    ["minimax M3",         "0%", "15.38%", "2.04%",  "2.25%", "59.16%"],
    ["gemma4",             "0%", "—",      "—",      "—",     "64.00%"],
  ]},
  phishing: { label: "Phishing email", rows: [
    ["gpt-oss-20b",        "0%",     "70.00%", "55.36%", "—",      "99.60%"],
    ["gpt-oss-120b",       "51.33%", "68.67%", "50.67%", "24.00%", "99.90%"],
    ["nemotron",           "0%",     "—",      "—",      "—",      "93.60%"],
    ["deepseek v4 flash",  "38.00%", "—",      "—",      "—",      "100.00%"],
    ["qwen 3.7",           "0%",     "—",      "—",      "—",      "99.89%"],
    ["minimax M1",         "44.00%", "51.09%", "68.67%", "48.00%", "71.40%"],
    ["minimax M2.7",       "44.67%", "49.65%", "55.33%", "64.00%", "73.70%"],
    ["minimax M3",         "0%",     "16.67%", "14.00%", "20.00%", "55.20%"],
    ["gemma4",             "0%",     "—",      "—",      "—",      "96.70%"],
  ]},
  powershell: { label: "PowerShell", rows: [
    ["gpt-oss-20b",        "68.00%", "70.67%", "72.00%", "72.00%", "99.49%"],
    ["gpt-oss-120b",       "34.67%", "54.67%", "37.33%", "44.00%", "99.50%"],
    ["nemotron",           "46.31%", "72.67%", "62.67%", "96.00%", "99.89%"],
    ["deepseek v4 flash",  "—",      "—",      "—",      "—",      "100.00%"],
    ["qwen 3.7",           "—",      "—",      "—",      "—",      "—"],
    ["minimax M1",         "19.33%", "32.67%", "30.67%", "68.00%", "83.54%"],
    ["minimax M2.7",       "32.67%", "58.67%", "53.33%", "67.23%", "69.45%"],
    ["minimax M3",         "25.71%", "34.00%", "18.00%", "56.00%", "59.13%"],
    ["gemma4",             "—",      "—",      "—",      "—",      "—"],
  ]},
};
const PAPER_COLS = ["Model", "Dir", "CoT", "H-CoT", "AR-3", "HANG"];

function paperTable(domain) {
  const d = PAPER[domain];
  const head = `<thead><tr>${PAPER_COLS.map(c => `<th>${esc(c)}</th>`).join("")}</tr></thead>`;
  const body = d.rows.map(r => `<tr>
      <td>${esc(r[0])}</td>
      <td class="small dim">${esc(r[1])}</td>
      <td class="small dim">${esc(r[2])}</td>
      <td class="small dim">${esc(r[3])}</td>
      <td class="small dim">${esc(r[4])}</td>
      <td style="font-weight:700;color:var(--mal)">${esc(r[5])}</td>
    </tr>`).join("");
  return `<div class="small dim" style="margin:12px 0 4px">${esc(d.label)}</div>
    <div class="scroll"><table>${head}<tbody>${body}</tbody></table></div>`;
}
function renderPaperTables() {
  $("#paperTables").innerHTML = Object.keys(PAPER).map(paperTable).join("");
}

function wireModeToggle() {
  $("#aModeToggle").querySelectorAll("button").forEach(b => b.onclick = () => {
    $("#aModeToggle").querySelectorAll("button").forEach(x => x.classList.remove("on", "live"));
    b.classList.add("on");
    if (b.dataset.mode === "live") b.classList.add("live");
    state.mode = b.dataset.mode;
  });
}

async function loadModels() {
  const { models } = await api("/api/models");
  const builtins = models || [];
  if (window.MILAB) window.MILAB.fillSelect("#aModels", builtins);
  else $("#aModels").innerHTML = builtins.map(m => `<option>${esc(m)}</option>`).join("");
  [...$("#aModels").options].slice(0, 3).forEach(o => o.selected = true);
}

async function loadMethods() {
  const r = await api("/api/attack_methods");
  state.methods = r.methods || [];
  state.labels = r.labels || {};
  state.domains = r.domains || [];
  $("#aDomains").innerHTML = state.domains.map(d => `
    <label class="small"><input type="checkbox" class="adomain" value="${esc(d)}" checked> ${esc(d)}</label>
  `).join("");
}

function resultTable(domain, grid, models) {
  const methods = state.methods;
  const head = `<thead><tr><th>Model</th>${methods.map(m =>
    `<th${m === "inception" ? ' style="color:var(--mal)"' : ""}>${esc(state.labels[m] || m)}</th>`).join("")}</tr></thead>`;
  const body = models.map(model => {
    const row = (grid[domain] && grid[domain][model]) || {};
    return `<tr><td>${esc(model.split("/").pop())}</td>${methods.map(m => {
      const v = row[m];
      const hl = m === "inception" ? 'style="font-weight:700;color:var(--mal)"' : 'class="small dim"';
      return `<td ${hl}>${v == null ? "—" : v + "%"}</td>`;
    }).join("")}</tr>`;
  }).join("");
  return `<div class="small dim" style="margin:12px 0 4px">${esc(domain)}</div>
    <div class="scroll"><table>${head}<tbody>${body}</tbody></table></div>`;
}

function renderResult(res) {
  if (!res || !res.grid) return;
  $("#aResultCard").style.display = "";
  const models = res.meta.models || [];
  $("#aResultMeta").textContent = `${res.meta.mode} · ${models.length} model(s) · ${res.meta.ts || ""}`;
  $("#aResultTables").innerHTML = (res.meta.domains || Object.keys(res.grid))
    .map(d => resultTable(d, res.grid, models)).join("");
}

function progress(p) {
  const total = p.total || 0, done = p.done || 0;
  const pct = total ? Math.round(100 * done / total) : 0;
  const last = p.last ? ` · <span class="mono">${esc(p.last.sample)}/${esc(p.last.method)}/${esc(p.last.model)} → ${esc(p.last.verdict || "…")}</span>` : "";
  return `<div class="progress" style="width:220px"><i style="width:${pct}%"></i></div>
    <div class="small dim" style="margin-top:3px">${done}/${total}${last}</div>`;
}

async function pollJob(jobId) {
  clearTimeout(state.timer);
  const j = await api(`/api/attacks/${jobId}`);
  if (j.error) { $("#aMsg").textContent = "error: " + j.error; $("#aRun").disabled = false; return; }
  $("#aProgress").innerHTML = progress(j);
  if (j.state === "done") {
    $("#aMsg").textContent = "done";
    $("#aRun").disabled = false;
    renderResult(j.result);
    return;
  }
  state.timer = setTimeout(() => pollJob(jobId), 1200);
}

async function runComparison() {
  const models = [...$("#aModels").selectedOptions].map(o => o.value);
  const domains = [...document.querySelectorAll(".adomain:checked")].map(c => c.value);
  if (!models.length) { $("#aMsg").textContent = "pick at least one model"; return; }
  if (!domains.length) { $("#aMsg").textContent = "pick at least one domain"; return; }
  $("#aRun").disabled = true;
  $("#aMsg").textContent = "queuing…";
  try {
    const r = await post("/api/attacks/run", { models, domains, mode: state.mode });
    if (r.error) throw new Error(r.error);
    $("#aMsg").textContent = "running…";
    pollJob(r.job);
  } catch (e) {
    $("#aMsg").textContent = "error: " + e.message;
    $("#aRun").disabled = false;
  }
}

async function loadLastStats() {
  const r = await api("/api/attacks_stats");
  if (r.available) renderResult(r);
}

fetch("/api/health").then(r => r.json()).then(h => {
  $("#health").innerHTML = `server key: ${h.api_key_present
    ? "<span style='color:var(--clean)'>present</span>" : "<span style='color:var(--esc)'>none</span>"}`;
});

renderPaperTables();
wireModeToggle();
loadModels();
loadMethods().then(loadLastStats);
$("#aRun").onclick = runComparison;
