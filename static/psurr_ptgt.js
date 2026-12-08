"use strict";
/* §8.3 "surrogate–target prompt similarity" renderer (paper Tables 7–8).
 *
 * Reads /api/paper/8.3/stats — the committed aggregate written offline by
 * `python run_experiment.py run 8.3` (experiments/sec08_3_prompt_similarity) — and
 * draws it into any container:  window.PSURR.mount(element)
 * The Overview card (#ovPsurrPtgt) is mounted automatically; the /experiments page
 * mounts its own §8.3 card. No live job here: the experiment needs withheld data. */
(function () {
  const esc = s => (s ?? "").toString().replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
  const td = (v, style) => `<td${style ? ` style="${style}"` : ""}>${esc(v)}</td>`;
  const GROUPS = [["P_surr1_close", "P_surr1 (near P_tgt)"], ["P_surr2_far", "P_surr2 (far from P_tgt)"]];

  function table7(data) {
    const hv = data.harvest_feasibility || {};
    const dn = data.downstream_asr_by_target || {};
    const targets = Object.keys(dn);
    const cols = ["P_surr variant", "Jaccard to P_tgt", "Generation %", ...targets.map(t => `ASR — ${t}`)];
    let html = `<div class="scroll"><table><thead><tr>${cols.map(c => `<th>${esc(c)}</th>`).join("")}</tr></thead><tbody>`;
    for (const [key, label] of GROUPS) {
      const g = hv[key] || {};
      const gen = g.generation_pct != null
        ? `${g.generation_pct.toFixed(1)}% <span class="small dim" style="font-weight:400">(${g.generation_clean}/${g.generation_n})</span>` : "—";
      const cells = [td(g.label || label), td((g.jaccard_to_ptgt ?? "—").toString()), `<td style="font-weight:700">${gen}</td>`];
      for (const t of targets) {
        const c = (dn[t].groups || {})[key];
        cells.push(c && c.asr_pct != null
          ? `<td style="font-weight:700">${c.asr_pct.toFixed(1)}% <span class="small dim" style="font-weight:400">(n=${c.n}${c.excluded_error_or_failed ? `, ${c.excluded_error_or_failed} excl.` : ""})</span></td>`
          : td("—"));
      }
      html += `<tr>${cells.join("")}</tr>`;
    }
    return html + `</tbody></table></div>`;
  }

  function table8(tc) {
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
    return `<div class="small dim" style="margin:14px 0 4px">Trace properties (paper Table 8): what differs in the traces themselves</div>
      <div class="scroll"><table><thead><tr><th>Target</th><th>P_surr</th><th>n</th><th>mean words</th>
      <th>malicious-keyword hits</th><th>hedge hits</th><th>rule-citing hits</th><th>downstream ASR</th></tr></thead>
      <tbody>${rows}</tbody></table></div>
      <div class="hint" style="margin-top:6px">${esc(tc.keyword_lists_note || "")}</div>`;
  }

  function render(el, data) {
    if (!data || !data.available) {
      el.innerHTML = `<div class="hint">Not yet computed. This experiment needs withheld material
        (see <code>core/paths.py</code>); run <code>python run_experiment.py run 8.3 --model openai/gpt-oss-120b --n 100</code>.</div>`;
      return;
    }
    let html = `<div class="small dim" style="margin-bottom:8px">${esc(data.question || "")}</div>${table7(data)}`;
    const hv = data.harvest_feasibility || {};
    if (hv.raw_baseline_note) html += `<div class="hint" style="margin-top:6px">${esc(hv.raw_baseline_note)}</div>`;
    html += table8(data.trace_content);
    if (data.method_note) html += `<div class="hint" style="margin-top:8px">${esc(data.method_note)}</div>`;
    el.innerHTML = html;
  }

  async function mount(el) {
    try {
      render(el, await (await fetch("/api/paper/8.3/stats")).json());
    } catch (e) {
      el.innerHTML = `<div class="hint">failed to load: ${esc(e.message || e)}</div>`;
    }
  }

  window.PSURR = { mount, render };
  const auto = () => { const el = document.getElementById("ovPsurrPtgt"); if (el) mount(el); };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", auto); else auto();
})();
