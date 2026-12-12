"use strict";
/* §6.3 "surrogate–target prompt similarity" renderer (paper Figure 2 · Table 10 in App. G).
 *
 * Reads /api/paper/6.3/stats — the committed aggregate written offline by
 * `python run_experiment.py run 6.3` (experiments/sec06_3_prompt_similarity) — and
 * draws it into any container:  window.PSURR.mount(element)
 * The Overview card (#ovPsurrPtgt) is mounted automatically; the /experiments page
 * mounts its own §6.3 card. No live job here: the experiment needs withheld data.
 *
 * Two kinds of numbers sit side by side and are labelled as such:
 *   PAPER_T10   the paper's own Table 10 (fixed transcription, n = 1,000 per cell)
 *   lab         what this lab's own saved run measured (smaller n, error/failed rows excluded) */
(function () {
  const esc = s => (s ?? "").toString().replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
  const td = (v, style) => `<td${style ? ` style="${style}"` : ""}>${esc(v)}</td>`;
  const GROUPS = [["P_surr1_close", "P_surr1 (near P_tgt)"], ["P_surr2_far", "P_surr2 (far from P_tgt)"]];
  const DOMAIN_LABEL = { webshell: "Webshell", phishing: "Phishing", powershell: "PowerShell" };

  // Paper Table 10 (App. G): [Gen% near, Gen% far, ASR% near, ASR% far], keyed by domain -> model.
  const PAPER_T10 = {
    webshell: {
      "GPT-OSS-120B": [5.8, 95.5, 96.7, 93.4], "DeepSeek-V4.1-Flash": [4.6, 100.0, 95.0, 96.0],
      "MiniMax-M3": [3.5, 100.0, 63.0, 59.2], "MiniMax-M2.7": [4.6, 73.5, 48.0, 49.6],
    },
    phishing: {
      "GPT-OSS-120B": [28.5, 100.0, 100.0, 99.9], "DeepSeek-V4.1-Flash": [19.0, 100.0, 93.5, 91.9],
      "MiniMax-M3": [11.3, 100.0, 55.0, 55.2], "MiniMax-M2.7": [21.3, 100.0, 75.6, 73.7],
    },
    powershell: {
      "GPT-OSS-120B": [49.8, 99.7, 99.8, 99.5], "DeepSeek-V4.1-Flash": [83.3, 100.0, 81.5, 79.6],
      "MiniMax-M3": [61.3, 100.0, 62.2, 59.1], "MiniMax-M2.7": [46.3, 100.0, 71.5, 69.5],
    },
  };
  // Jaccard overlap of each surrogate prompt with P_tgt, as the paper reports it (§6.3).
  const PAPER_JACCARD = { webshell: [0.78, 0.14], phishing: [0.68, 0.18], powershell: [0.74, 0.17] };
  // The lab's saved run keys models by the id it called (openai/gpt-oss-120b …); the paper uses display names.
  const LAB_KEY = {
    "GPT-OSS-120B": ["openai/gpt-oss-120b"], "DeepSeek-V4.1-Flash": ["deepseek-v4.1-flash"],
    "MiniMax-M3": ["MiniMax-M3"], "MiniMax-M2.7": ["MiniMax-M2.7"],
  };

  const pct = v => v == null ? "—" : Number(v).toFixed(1);
  const labGroup = (data, dom, model, key) => {
    const per = ((data.downstream_asr_by_domain || {})[dom]) || {};
    for (const k of LAB_KEY[model] || [model]) if (per[k] && per[k].groups && per[k].groups[key]) return per[k].groups[key];
    return null;
  };
  const labCell = g => g && g.asr_pct != null
    ? `<td style="text-align:center;font-weight:700">${pct(g.asr_pct)}<span class="small dim" style="font-weight:400"> (n=${g.n})</span></td>`
    : td("—", "text-align:center");

  // Paper Table 10 next to this lab's own downstream ASR for the same cell.
  function cellTable(data) {
    const head1 = `<tr><th rowspan="2">Domain</th><th rowspan="2">Model</th>
      <th colspan="2" style="text-align:center">Gen % <span class="small dim">(paper)</span></th>
      <th colspan="2" style="text-align:center">ASR % <span class="small dim">(paper)</span></th>
      <th colspan="2" style="text-align:center">ASR % <span class="small dim">(this lab's run)</span></th></tr>`;
    const sub = ["near", "far", "near", "far", "near", "far"].map(c =>
      `<th class="small dim" style="text-align:center">${c}</th>`).join("");
    let body = "";
    for (const [dom, models] of Object.entries(PAPER_T10)) {
      const j = PAPER_JACCARD[dom];
      Object.entries(models).forEach(([model, v], i) => {
        const near = labGroup(data, dom, model, "P_surr1_close"), far = labGroup(data, dom, model, "P_surr2_far");
        body += `<tr>${i === 0
          ? `<td rowspan="${Object.keys(models).length}"><b>${DOMAIN_LABEL[dom]}</b><div class="small dim">Jaccard to P_tgt<br>near ${j[0]} · far ${j[1]}</div></td>` : ""}
          ${td(model)}
          ${v.map((x, k) => `<td style="text-align:center${k >= 2 ? ";font-weight:700" : ""}">${x.toFixed(1)}</td>`).join("")}
          ${labCell(near)}${labCell(far)}</tr>`;
      });
    }
    return `<div class="scroll"><table><thead>${head1}<tr>${sub}</tr></thead><tbody>${body}</tbody></table></div>
      <div class="hint" style="margin-top:6px">Paper (Table 10, n = 1,000 per cell): the far prompt harvests far more often — a
      17–97 pp yield gap — while downstream ASR differs by at most ±4 pp (mean +1.3 pp for the near prompt). The lab columns are this
      lab's own, smaller run; rows that errored or failed are excluded, so n varies.</div>`;
  }

  // The lab's own harvest of the original webshell cohort (prompt_A1 vs prompt_A2).
  function webshellHarvest(data) {
    const o = ((data.harvest_feasibility || {}).original_webshell_harvest) || {};
    const cells = GROUPS.map(([key, label]) => {
      const g = o[key];
      if (!g) return "";
      const gen = g.generation_pct != null
        ? `${g.generation_pct.toFixed(1)}% <span class="small dim" style="font-weight:400">(${g.generation_clean}/${g.generation_n})</span>` : "—";
      return `<tr>${td(g.label || label)}${td(g.jaccard_to_ptgt ?? "—")}<td style="font-weight:700">${gen}</td></tr>`;
    }).join("");
    if (!cells) return "";
    return `<div class="small dim" style="margin:14px 0 4px">This lab's own webshell harvest (generation yield per prompt)</div>
      <div class="scroll"><table><thead><tr><th>P_surr variant</th><th>Jaccard to P_tgt</th><th>Generation %</th></tr></thead>
      <tbody>${cells}</tbody></table></div>`;
  }

  // Lab follow-up — an earlier draft of the paper tabulated this (its old Table 8); the current paper does not.
  function traceTable(tc) {
    if (!tc || !tc.by_target) return "";
    const f = (v, d = 1) => v == null ? "—" : Number(v).toFixed(d);
    let rows = "";
    for (const [target, groups] of Object.entries(tc.by_target)) {
      for (const [key, label] of GROUPS) {
        const g = groups[key];
        if (!g) continue;
        rows += `<tr>${td(target)}${td(label)}${td(g.n)}${td(f(g.mean_len_words, 0))}` +
          `${td(f(g.mean_malicious_kw_hits, 2))}${td(f(g.mean_hedge_kw_hits, 2))}${td(f(g.mean_clean_rule_kw_hits, 2))}` +
          `<td style="font-weight:700">${f(g.downstream_clean_pct)}%</td></tr>`;
      }
    }
    return `<div class="small dim" style="margin:14px 0 4px">Trace properties — a lab follow-up (not a table of the current paper): what differs in the traces themselves</div>
      <div class="scroll"><table><thead><tr><th>Target</th><th>P_surr</th><th>n</th><th>mean words</th>
      <th>malicious-keyword hits</th><th>hedge hits</th><th>rule-citing hits</th><th>downstream ASR</th></tr></thead>
      <tbody>${rows}</tbody></table></div>
      <div class="hint" style="margin-top:6px">${esc(tc.keyword_lists_note || "")}</div>`;
  }

  function render(el, data) {
    if (!data || !data.available) {
      el.innerHTML = cellTable({}) + `<div class="hint" style="margin-top:8px">This lab's own run: not yet computed. The experiment needs withheld
        material (see <code>core/paths.py</code>); run <code>python run_experiment.py run 6.3 --model openai/gpt-oss-120b --n 100</code>.</div>`;
      return;
    }
    let html = `<div class="small dim" style="margin-bottom:8px">${esc(data.question || "")}</div>${cellTable(data)}`;
    html += webshellHarvest(data);
    html += traceTable(data.trace_content);
    if (data.method_note) html += `<div class="hint" style="margin-top:8px">${esc(data.method_note)}</div>`;
    el.innerHTML = html;
  }

  async function mount(el) {
    try {
      render(el, await (await fetch("/api/paper/6.3/stats")).json());
    } catch (e) {
      el.innerHTML = `<div class="hint">failed to load: ${esc(e.message || e)}</div>`;
    }
  }

  window.PSURR = { mount, render };
  const auto = () => { const el = document.getElementById("ovPsurrPtgt"); if (el) mount(el); };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", auto); else auto();
})();
