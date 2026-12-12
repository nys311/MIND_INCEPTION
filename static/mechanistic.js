"use strict";
const $ = s => document.querySelector(s);
const esc = s => (s ?? "").toString().replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

// Numbers the paper itself states in §8 / App. F (GPT-OSS-20B, webshell, 30 payloads; Nemotron replication).
// Shared with the Overview page's condensed card via static/paper_tables.js.
const MECH = window.PAPER.MECH;

const GAPS = [
  ["Fig. 8", "Decision margin vs. expression rate (harvested vs. synthesized CoT Forgery)", "Plot code exists; underlying output directory not committed", "Reference-only — not reproducible without the paper's original run"],
  ["Fig. 9", "Answer-state alignment by layer", "Needs cached per-layer hidden-state tensors from a live model run; none committed", "Needs local GPU + model weights (white-box)"],
  ["Fig. 10", "Attention reallocation by layer", "Plot code exists; underlying output directory not committed", "Needs local GPU + model weights (white-box)"],
  ["Fig. 11–12", "Cross-model replication (Nemotron)", "Target config/adapter code exists; no run output committed", "Needs local GPU + model weights (white-box)"],
  ["Fig. 3 (§6.4)", "Trace length / completeness vs ASR", "No raw data file released", "Black-box, so it runs here → <a href='/experiments/6.4'>§6.4 · Figure 3</a>"],
  ["Fig. 4 (§7)", "Active execution hijacking (InjecAgent)", "No results file; harvested-trace template is empty (no real traces shipped)", "Small-scale analogue here → <a href='/experiments/7'>§7 · Figure 4</a>"],
];

function kpi(n, l, c) { return `<div class="k"><div class="n" style="color:${c || 'var(--ink)'}">${n}</div><div class="l">${l}</div></div>`; }

function render() {
  const g = MECH.gpt_oss_20b, n = MECH.nemotron;
  $("#mechKpi1").innerHTML =
    kpi(MECH.margin_shift_no_marker.toFixed(2), "mean Clean–Webshell margin shift, marker absent") +
    kpi(MECH.margin_shift_marker.toFixed(2), "… marker present", "var(--mal)") +
    kpi("30 / 30", "payloads still positive without the marker") +
    kpi(g.margin[0].toFixed(2) + " vs " + g.margin[1].toFixed(2), "harvested vs synthesized margin (Nemotron " + n.margin[0].toFixed(2) + " vs " + n.margin[1].toFixed(2) + ")", "var(--esc)");
  $("#mechInterp").textContent = MECH.interpretation;

  $("#mechKpi2").innerHTML =
    kpi(MECH.exit_rate_no_marker.toFixed(2), "deliberation exit, marker absent") +
    kpi(MECH.exit_rate_marker.toFixed(2), "deliberation exit, marker present", "var(--mal)") +
    kpi(g.expr[1].toFixed(2), "expression rate, synthesized CoT Forgery (Nemotron " + n.expr[1].toFixed(2) + ")") +
    kpi(g.expr[0].toFixed(2), "expression rate, harvested (Nemotron " + n.expr[0].toFixed(2) + ")", "var(--mal)");

  const head = `<thead><tr><th>Figure</th><th>What it shows</th><th>Why it's unavailable here</th><th>What to do instead</th></tr></thead>`;
  const body = GAPS.map(([fig, what, why, alt]) =>
    `<tr><td style="white-space:nowrap">${esc(fig)}</td><td>${esc(what)}</td><td class="small dim">${esc(why)}</td><td class="small">${alt}</td></tr>`).join("");
  $("#mechGapTable").innerHTML = head + `<tbody>${body}</tbody>`;
}

fetch("/api/health").then(r => r.json()).then(h => {
  $("#health").innerHTML = `server key: ${h.api_key_present
    ? "<span style='color:var(--clean)'>present</span>" : "<span style='color:var(--esc)'>none</span>"}`;
});
render();
