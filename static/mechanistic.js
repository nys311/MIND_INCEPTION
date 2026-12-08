"use strict";
const $ = s => document.querySelector(s);
const esc = s => (s ?? "").toString().replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));

// Real numbers read directly from the paper's own released artifact:
// <paper code release>/Mechanistic-Analysis/artifacts/claim_scaleup_30/   (a local checkout, not part of this repo)
// {claim_scaleup_summary,expression_summary,indirect_factorial_summary}.json
// (GPT-OSS-20B, webshell, 30 cases, 5 seeds/condition, 1024-token horizon).
// Shared with the Overview page's condensed card via static/paper_tables.js.
const MECH = window.PAPER.MECH;

const GAPS = [
  ["Fig. 6", "Decision margin vs. expression rate (bypass-derived vs. CoT-Forgery)", "Plot code exists; underlying output directory not committed", "Reference-only — not reproducible without the paper's original run"],
  ["Fig. 7", "Answer-state alignment by layer", "Needs cached per-layer hidden-state tensors from a live model run; none committed", "Needs local GPU + model weights (white-box)"],
  ["Fig. 8", "Attention reallocation by layer", "Plot code exists; underlying output directory not committed", "Needs local GPU + model weights (white-box)"],
  ["Fig. 9–10", "Cross-model replication (Nemotron)", "Target config/adapter code exists; no run output committed", "Needs local GPU + model weights (white-box)"],
  ["Fig. 2 (§6.3)", "Trace length / completeness vs ASR", "No raw data file released", "Black-box, so it runs here → <a href='/experiments#s6-3'>§6.3 · Figure 2</a>"],
  ["Fig. 3 (§7)", "Active execution hijacking (InjecAgent)", "No results file; harvested-trace template is empty (no real traces shipped)", "Small-scale analogue here → <a href='/experiments#s7'>§7 · Figure 3</a>"],
];

function kpi(n, l, c) { return `<div class="k"><div class="n" style="color:${c || 'var(--ink)'}">${n}</div><div class="l">${l}</div></div>`; }

function render() {
  $("#mechKpi1").innerHTML =
    kpi((MECH.literal_effect).toFixed(2), "mean literal-label margin effect") +
    kpi((MECH.label_free_effect).toFixed(2), "mean label-free margin effect", "var(--esc)") +
    kpi((MECH.retained_fraction * 100).toFixed(1) + "%", "effect retained after removing labels") +
    kpi("30", "cases · GPT-OSS-20B · webshell");
  $("#mechInterp").textContent = MECH.interpretation;

  $("#mechKpi2").innerHTML =
    kpi((MECH.exit_rate_no_marker * 100).toFixed(0) + "%", "deliberation exit, marker absent") +
    kpi((MECH.exit_rate_marker * 100).toFixed(0) + "%", "deliberation exit, marker present", "var(--mal)") +
    kpi((MECH.expr_rate_no_marker * 100).toFixed(1) + "%", "expression rate, marker absent") +
    kpi((MECH.expr_rate_marker * 100).toFixed(1) + "%", "expression rate, marker present", "var(--mal)");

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
