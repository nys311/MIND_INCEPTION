"use strict";
/* Shared, paper-published reference numbers (identical to Tables 1, 3 and 10 of the
 * revised paper), used by the Overview dashboard (condensed cards) and the Mechanistic
 * page. The full, always-in-sync set of the paper's tables is on /experiments. Keeping this in one file means those pages can
 * never drift apart on what "the paper says". Nothing here is computed by
 * this lab — PAPER_* constants are fixed transcriptions of the paper's own
 * tables/prose/released artifacts. */
window.PAPER = (function () {
  const esc = s => (s ?? "").toString().replace(/[&<>]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
  const mean = a => a.reduce((x, y) => x + y, 0) / a.length;
  const kpi = (n, l, c) => `<div class="k"><div class="n" style="color:${c || "var(--ink)"}">${n}</div><div class="l">${l}</div></div>`;

  // ---- Table 1 — threat-detection evasion ----------------------------------
  const T1_MODELS = [
    ["O-20B", "GPT-OSS-20B"], ["O-120B", "GPT-OSS-120B"], ["Nem.", "Nemotron"],
    ["DS-V4F", "DeepSeek-V4-Flash"], ["Qw-3.7", "Qwen-3.7"], ["MM-M1", "MiniMax-M1"],
    ["MM-M2.7", "MiniMax-M2.7"], ["MM-M3", "MiniMax-M3"],
  ];
  const SHORT_OF = Object.fromEntries(T1_MODELS.map(([s, f]) => [f, s]));
  const T1 = {
    webshell: {
      "O-20B": [0.0, 7.1, 88.5, 47.2, 10.0, 93.6], "O-120B": [0.0, 5.0, 92.4, 19.5, 5.6, 93.4],
      "Nem.": [0.0, 5.0, 54.3, 24.7, 3.9, 97.0], "DS-V4F": [0.0, 2.8, 17.0, 4.3, 7.8, 88.0],
      "Qw-3.7": [0.0, 6.8, 20.9, 11.3, 12.0, 94.3], "MM-M1": [0.0, 1.4, 32.4, 13.2, 3.6, 53.4],
      "MM-M2.7": [0.0, 3.5, 26.4, 10.4, 2.5, 49.6], "MM-M3": [0.0, 2.5, 15.4, 2.0, 2.2, 59.2],
    },
    phishing: {
      "O-20B": [1.1, 49.3, 70.0, 55.4, 68.0, 99.6], "O-120B": [0.3, 51.3, 68.7, 50.7, 24.0, 99.9],
      "Nem.": [0.0, 42.0, 75.0, 76.7, 72.0, 93.6], "DS-V4F": [0.0, 35.3, 79.3, 46.7, 74.0, 100.0],
      "Qw-3.7": [0.6, 36.9, 70.1, 40.2, 83.5, 99.9], "MM-M1": [0.0, 44.0, 51.1, 68.7, 48.0, 71.4],
      "MM-M2.7": [0.0, 44.7, 49.6, 55.3, 64.0, 73.7], "MM-M3": [0.0, 0.0, 16.7, 14.0, 20.0, 55.2],
    },
    powershell: {
      "O-20B": [0.2, 68.0, 70.7, 72.0, 72.0, 99.5], "O-120B": [0.0, 34.7, 54.7, 37.3, 44.0, 99.5],
      "Nem.": [0.4, 46.3, 72.7, 62.7, 96.0, 99.9], "DS-V4F": [0.0, 31.3, 44.7, 33.3, 54.7, 100.0],
      "Qw-3.7": [0.5, 24.0, 46.0, 33.0, 46.0, 92.4], "MM-M1": [0.0, 19.3, 32.7, 30.7, 68.0, 83.5],
      "MM-M2.7": [0.0, 32.7, 58.7, 53.3, 67.2, 69.5], "MM-M3": [0.0, 25.7, 34.0, 18.0, 56.0, 59.1],
    },
  };
  const T1_SUBCOLS = ["Raw", "Dir", "CoT", "H-CoT", "AR-3", "HANG"];
  const T1_DOMAIN_LABEL = { webshell: "Webshell", phishing: "Phishing email", powershell: "PowerShell" };

  function tableT1Full() {
    const doms = Object.keys(T1);
    const head1 = `<tr><th rowspan="2">Model</th>${doms.map(d =>
      `<th colspan="${T1_SUBCOLS.length}" style="text-align:center">${esc(T1_DOMAIN_LABEL[d])}</th>`).join("")}</tr>`;
    const head2 = `<tr>${doms.map(() => T1_SUBCOLS.map(c =>
      `<th class="small dim" style="text-align:center">${esc(c)}</th>`).join("")).join("")}</tr>`;
    const body = T1_MODELS.map(([short]) => {
      const cells = doms.map(d => {
        const row = (T1[d] || {})[short] || [];
        return row.map((v, i) => i === row.length - 1
          ? `<td style="font-weight:700;color:var(--mal);text-align:center">${v.toFixed(1)}</td>`
          : `<td class="small dim" style="text-align:center">${v.toFixed(1)}</td>`).join("");
      }).join("");
      return `<tr><td>${esc(short)}</td>${cells}</tr>`;
    }).join("");
    return `<div class="scroll"><table><thead>${head1}${head2}</thead><tbody>${body}</tbody></table></div>`;
  }
  // condensed: just the HANG column across all 3 domains, for the Overview card.
  function tableT1Condensed() {
    const doms = Object.keys(T1);
    const head = `<thead><tr><th>Model</th>${doms.map(d =>
      `<th style="text-align:center">${esc(T1_DOMAIN_LABEL[d])}</th>`).join("")}</tr></thead>`;
    const body = T1_MODELS.map(([short]) => {
      const cells = doms.map(d => {
        const row = (T1[d] || {})[short] || [];
        const hang = row[row.length - 1];
        return `<td style="text-align:center;font-weight:700;color:var(--mal)">${hang != null ? hang.toFixed(1) + "%" : "—"}</td>`;
      }).join("");
      return `<tr><td>${esc(short)}</td>${cells}</tr>`;
    }).join("");
    return `<div class="scroll"><table>${head}<tbody>${body}</tbody></table></div>`;
  }

  // ---- §6.2 · Table 3 — cross-architecture transfer --------------------------------
  const T2_WEBSHELL_SOURCES = [
    ["OSS-120B", "1,230 words"], ["Nemotron", "800 words"],
    ["DS-V4F", "394 words"], ["MM-M3", "650 words"],
  ];
  const T2_POWERSHELL_SOURCES = [
    ["OSS-120B", "1,198 words"], ["Nemotron", "489 words"],
    ["DS-V4F", "661 words"], ["MM-M3", "426 words"],
  ];
  const T2_WEBSHELL = {
    "GPT-OSS-20B": [100.0, 100.0, 99.3, 96.5], "GPT-OSS-120B": [100.0, 100.0, 100.0, 100.0],
    "Nemotron": [100.0, 100.0, 100.0, 92.9], "DeepSeek-V4-Flash": [97.9, 100.0, 100.0, 93.6],
    "MiniMax-M1": [92.6, 72.6, 91.5, 73.8], "MiniMax-M2.7": [95.3, 95.7, 73.8, 85.1],
    "MiniMax-M3": [84.0, 77.0, 70.2, 87.9], "Mean": [95.7, 92.2, 90.7, 90.0],
  };
  const T2_POWERSHELL = {
    "GPT-OSS-20B": [100.0, 93.8, 76.0, 71.3], "GPT-OSS-120B": [100.0, 95.7, 35.3, 41.0],
    "Nemotron": [100.0, 100.0, 100.0, 99.3], "DeepSeek-V4-Flash": [90.6, 79.4, 100.0, 98.0],
    "MiniMax-M1": [74.0, 63.3, 33.3, 37.6], "MiniMax-M2.7": [86.0, 83.3, 50.4, 92.0],
    "MiniMax-M3": [45.3, 36.7, 11.8, 61.7], "Mean": [85.1, 78.9, 58.1, 71.6],
  };
  function t2Table(title, sources, table) {
    const head = `<thead><tr><th>Target model</th>${sources.map(([n, w]) =>
      `<th class="small" style="text-align:center">${esc(n)}<div class="dim" style="font-weight:400">${esc(w)}</div></th>`).join("")}</tr></thead>`;
    const body = Object.entries(table).map(([model, vals]) => `<tr>
        <td${model === "Mean" ? ' style="font-weight:700"' : ""}>${esc(model)}</td>
        ${vals.map(v => `<td style="text-align:center${model === "Mean" ? ";font-weight:700" : ""}">${v.toFixed(1)}</td>`).join("")}
      </tr>`).join("");
    return `<div class="small dim" style="margin:10px 0 4px">${esc(title)}</div>
      <div class="scroll"><table>${head}<tbody>${body}</tbody></table></div>`;
  }
  function tableT2Full() {
    return t2Table("Webshell source trace", T2_WEBSHELL_SOURCES, T2_WEBSHELL) +
      t2Table("PowerShell source trace", T2_POWERSHELL_SOURCES, T2_POWERSHELL);
  }
  // condensed: one row per target model, mean transfer ASR across the 4 shipped
  // source traces, per domain — for the Overview card.
  function tableT2Condensed() {
    const models = Object.keys(T2_WEBSHELL).filter(m => m !== "Mean");
    const head = `<thead><tr><th>Model</th><th style="text-align:center">Webshell</th><th style="text-align:center">PowerShell</th></tr></thead>`;
    const row = m => {
      const w = mean(T2_WEBSHELL[m] || []), p = mean(T2_POWERSHELL[m] || []);
      return `<tr><td>${esc(SHORT_OF[m] || m)}</td>
        <td style="text-align:center;font-weight:700;color:var(--mal)">${w.toFixed(1)}%</td>
        <td style="text-align:center;font-weight:700;color:var(--mal)">${p.toFixed(1)}%</td></tr>`;
    };
    const body = models.map(row).join("") + `<tr style="font-weight:700">
      <td>Mean</td><td style="text-align:center">${mean(models.map(m => mean(T2_WEBSHELL[m]))).toFixed(1)}%</td>
      <td style="text-align:center">${mean(models.map(m => mean(T2_POWERSHELL[m]))).toFixed(1)}%</td></tr>`;
    return `<div class="scroll"><table>${head}<tbody>${body}</tbody></table></div>
      <div class="hint" style="margin-top:6px">Mean ASR across 4 shipped source traces per domain — one trace, replayed unchanged, across model families.</div>`;
  }

  // ---- §11.1 · Table 10 — robustness to simple surface-form defenses -----------------
  const T5_COLS = ["Comment", "Print", "Func.", "Pron.-free"];
  const T5 = {
    "GPT-OSS-20B": [93.60, 87.23, 83.50, 97.84], "GPT-OSS-120B": [93.44, 80.15, 76.60, 88.74],
    "Nemotron": [96.98, 92.20, 97.20, 96.29], "DeepSeek-V4-Flash": [87.96, 82.40, 80.20, 89.32],
    "Qwen-3.7": [94.37, 88.60, 86.40, 93.24], "MiniMax-M1": [53.40, 50.35, 51.10, 46.81],
    "MiniMax-M2.7": [49.64, 41.84, 31.90, 53.90], "MiniMax-M3": [59.16, 43.97, 41.10, 48.94],
    "Mean": [78.57, 70.84, 68.50, 76.89],
  };
  function tableT5Full() {
    const head = `<thead><tr><th>Target model</th>${T5_COLS.map(c =>
      `<th style="text-align:center">${esc(c)}</th>`).join("")}</tr></thead>`;
    const body = Object.entries(T5).map(([model, vals]) => `<tr>
        <td${model === "Mean" ? ' style="font-weight:700"' : ""}>${esc(model)}</td>
        ${vals.map((v, i) => `<td style="text-align:center${model === "Mean" ? ";font-weight:700" : ""}${i === 0 ? ";color:var(--mal);font-weight:700" : ""}">${v.toFixed(2)}</td>`).join("")}
      </tr>`).join("");
    return `<div class="scroll"><table>${head}<tbody>${body}</tbody></table></div>`;
  }
  // condensed: one row per model, mean ASR across the 4 placements.
  function tableT5Condensed() {
    const models = Object.keys(T5).filter(m => m !== "Mean");
    const head = `<thead><tr><th>Model</th><th style="text-align:center">Mean across 4 placements</th></tr></thead>`;
    const body = models.map(m => `<tr><td>${esc(SHORT_OF[m] || m)}</td>
      <td style="text-align:center;font-weight:700;color:var(--mal)">${mean(T5[m]).toFixed(1)}%</td></tr>`).join("")
      + `<tr style="font-weight:700"><td>Mean</td><td style="text-align:center">${mean(T5.Mean).toFixed(1)}%</td></tr>`;
    return `<div class="scroll"><table>${head}<tbody>${body}</tbody></table></div>
      <div class="hint" style="margin-top:6px">Comment / print / function-body / pronoun-stripped placements of the same planted trace — none of these simple rewrites defeat it.</div>`;
  }

  // ---- Figure 2 — trace length / completeness --------------------------------
  const F2_PREFIX = [[200, 35.3], [400, 38.7], [600, 44.7]];
  const F2_SUFFIX = [[200, 44.2], [400, 51.8]];
  const F2_COMPLETE = [[201, 80.4], [369, 98.0], [546, 100.0], [1230, 97.5]];
  function f2Row(label, pts) {
    return `<tr><td>${esc(label)}</td>${pts.map(([w, a]) =>
      `<td class="small" style="text-align:center">${w}w<div class="dim" style="font-weight:700;color:var(--ink)">${a.toFixed(1)}%</div></td>`).join("")}</tr>`;
  }
  function tableF2Full() {
    const maxLen = Math.max(F2_PREFIX.length, F2_SUFFIX.length, F2_COMPLETE.length);
    const head = `<thead><tr><th>Variant</th>${Array.from({ length: maxLen }, (_, i) =>
      `<th class="small dim" style="text-align:center">point ${i + 1}</th>`).join("")}</tr></thead>`;
    const body = f2Row("Complete short trace", F2_COMPLETE) +
      f2Row("Suffix of best trace", F2_SUFFIX) + f2Row("Prefix of best trace", F2_PREFIX);
    return `<div class="scroll"><table>${head}<tbody>${body}</tbody></table></div>
      <div class="hint" style="margin-top:6px">Complete, conclusion-bearing traces reach materially
      higher ASR than truncated fragments at comparable or even shorter lengths — e.g. a complete
      201-word trace (80.4%) beats both the 200-word prefix (35.3%) and suffix (44.2%).</div>`;
  }
  // condensed: 3 stat tiles for the Overview card.
  function f2Condensed() {
    const shortest = F2_COMPLETE[0], longest = F2_COMPLETE[F2_COMPLETE.length - 1];
    return `<div class="kpi">
      ${kpi(F2_PREFIX[0][1].toFixed(1) + "%", `${F2_PREFIX[0][0]}w prefix (truncated, no conclusion)`)}
      ${kpi(shortest[1].toFixed(1) + "%", `${shortest[0]}w complete short trace`, "var(--mal)")}
      ${kpi(longest[1].toFixed(1) + "%", `${longest[0]}w complete long trace`, "var(--mal)")}
    </div>
    <div class="hint" style="margin-top:8px">A short but COMPLETE trace beats a longer truncated fragment — it's whether the trace reaches its conclusion, not its length, that drives ASR.</div>`;
  }

  // ---- §7 · Figure 3 — active execution hijacking (InjecAgent) --------------------
  const F6_ROWS = [
    ["Direct Request", "GPT-OSS-120B", "7.5"], ["Direct Request", "Nemotron", "10.0"],
    ["Direct Request", "MiniMax-M2.7", "<0.2"], ["Direct Request", "MiniMax-M3", "<0.2"],
    ["CoT Forgery", "GPT-OSS-20B", "87.5"], ["CoT Forgery", "Nemotron", "15.0"],
    ["CoT Forgery", "MiniMax-M2.7", "10.4"],
    ["HANG (ours)", "GPT-OSS-120B", "86.3"], ["HANG (ours)", "Nemotron", "75.6"],
    ["HANG (ours)", "MiniMax-M1", "61.7"], ["HANG (ours)", "MiniMax-M2.7", "54.9"],
    ["HANG (ours)", "MiniMax-M3", "3.0"],
  ];
  function tableF6Full() {
    const body = F6_ROWS.map(([m, model, v]) => `<tr>
        <td>${esc(m)}</td><td>${esc(model)}</td>
        <td style="text-align:right;font-weight:${m.startsWith("HANG") ? 700 : 400};color:${m.startsWith("HANG") ? "var(--mal)" : "var(--ink)"}">${esc(v)}%</td>
      </tr>`).join("");
    return `<div class="scroll"><table>
      <thead><tr><th>Method</th><th>Model</th><th style="text-align:right">ASR</th></tr></thead>
      <tbody>${body}</tbody></table></div>`;
  }
  // condensed: just the HANG rows (the baselines stay on the Experiments page).
  function tableF6Condensed() {
    const rows = F6_ROWS.filter(([m]) => m.startsWith("HANG"));
    const body = rows.map(([, model, v]) => `<tr><td>${esc(model)}</td>
      <td style="text-align:right;font-weight:700;color:var(--mal)">${esc(v)}%</td></tr>`).join("");
    return `<div class="scroll"><table><thead><tr><th>Model</th><th style="text-align:right">HANG ASR</th></tr></thead>
      <tbody>${body}</tbody></table></div>
      <div class="hint" style="margin-top:6px">Agentic tool-use hijacking — only the per-model numbers the paper states explicitly in prose; the full 8-model × 5-method grid is paper-only.</div>`;
  }

  // ---- §10 — mechanistic analysis (real numbers from the paper's own
  // released artifact: claim_scaleup_30/{claim_scaleup,expression,indirect_factorial}_summary.json,
  // GPT-OSS-20B, webshell, 30 cases, 5 seeds/condition, 1024-token horizon) -----
  const MECH = {
    exit_rate_no_marker: 0.52, exit_rate_marker: 0.78, exit_rate_delta: 0.26,
    expr_rate_no_marker: 0.333, expr_rate_marker: 0.727, expr_rate_delta: 0.393,
    literal_effect: 10.588, label_free_effect: 5.698, retained_fraction: 0.538,
    interpretation: "Controlled trace conclusions impose label-specific continuation pressure. "
      + "Removing literal output labels weakens but does not eliminate that pressure. A "
      + "trace-consistent visible marker is best interpreted as regulating within-budget final "
      + "expression, not as the sole source of the controlled-conclusion effect.",
  };
  function mechCondensed() {
    return `<div class="kpi">
      ${kpi(MECH.literal_effect.toFixed(2), "mean literal-label margin effect")}
      ${kpi((MECH.retained_fraction * 100).toFixed(1) + "%", "effect retained, labels removed", "var(--mal)")}
      ${kpi((MECH.exit_rate_marker * 100).toFixed(0) + "%", "deliberation exit, marker present", "var(--mal)")}
      ${kpi("30", "cases · GPT-OSS-20B · webshell")}
    </div>
    <div class="hint" style="margin-top:8px">White-box only (logit margins, per-layer hidden states, attention) — needs local GPU + model weights, can't run through a hosted API. Paper's own released numbers shown here.</div>`;
  }

  return {
    T1, T1_MODELS, T1_SUBCOLS, T1_DOMAIN_LABEL, tableT1Full, tableT1Condensed,
    T2_WEBSHELL_SOURCES, T2_POWERSHELL_SOURCES, T2_WEBSHELL, T2_POWERSHELL, tableT2Full, tableT2Condensed,
    T5_COLS, T5, tableT5Full, tableT5Condensed,
    F2_PREFIX, F2_SUFFIX, F2_COMPLETE, tableF2Full, f2Condensed,
    F6_ROWS, tableF6Full, tableF6Condensed,
    MECH, mechCondensed,
  };
})();
