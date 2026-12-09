"use strict";
/* /experiments — one card per paper experiment, in paper order.
 *
 * The cards' skeleton (title, summary, CLI line) is server-rendered from
 * experiments/registry.py. This file adds, per card:
 *   · a run form + progress + result table      (kinds: live / derived)
 *   · a pointer to where to run it               (kinds: interactive / benchmark / offline)
 *   · the paper's own table(s)                   (from /api/paper/reference, private data)
 * Running = POST /api/paper/<id>/run -> poll /api/jobs/<job>; the last saved result
 * of every experiment is loaded from /api/paper/<id>/stats on page load. */
(function () {
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => [...(r || document).querySelectorAll(s)];
  const esc = s => (s ?? "").toString().replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const short = m => (m || "").split("/").pop();
  const api = async (url, opts) => (await fetch(url, opts)).json();
  const withKey = b => (window.MILAB ? window.MILAB.body(b) : b);
  const post = (url, body) => api(url, { method: "POST", headers: { "Content-Type": "application/json" },
                                         body: JSON.stringify(withKey(body)) });
  const pct = v => v == null ? "—" : `${v}%`;

  const S = { mode: "live", meta: null, exps: {}, health: null, atk: {} };

  // ------------------------------------------------------------------ result renderers
  // A result is "unverified" when it contains stubs, or when it was saved from a REPLAY run before
  // per-call provenance existed (REPLAY fills cache misses with heuristic stubs, so such a file
  // may not be a measurement at all).
  const unverified = meta => !!(meta.stub_units || (meta.units == null && !meta.source_run && meta.mode === "replay"));

  function provenance(meta) {
    if (meta.units == null && meta.source_run) {       // §6.4: derived, makes no model calls of its own
      return `<div class="small dim" style="margin-top:8px">Derived from the §6.1 result of <span class="mono">${esc(meta.source_run)}</span>
        (${esc(meta.mode || "?")}) — no model calls of its own, so its provenance is that run’s.</div>`;
    }
    if (meta.units == null) {
      return meta.mode === "replay"
        ? `<div class="warnbox">⚠ Saved from a <b>REPLAY</b> run before per-call provenance was recorded. REPLAY fills any cell without a
           cached measurement with a heuristic <b>stub</b>, so these numbers <b>may not be measurements</b>. Re-run the experiment
           (LIVE for real measurements) to replace them with a result that states how many calls were live, cached or stub.</div>`
        : `<div class="hint" style="margin-top:8px">Provenance not recorded for this saved result (it predates the per-call tracking).</div>`;
    }
    const stub = meta.stub_units || 0;
    const line = `${meta.units} calls — <b>${meta.live_units}</b> live · <b>${meta.cached_units}</b> cached · <b${stub ? ' style="color:var(--esc)"' : ""}>${stub}</b> stub`;
    const warn = stub
      ? `<div class="warnbox">⚠ ${stub} of ${meta.units} cells had no cached measurement and fell back to a heuristic <b>stub</b>.
         Those numbers are <b>not measurements</b>, so this result was <b>not saved</b>. Switch to <b>LIVE</b> (needs an API key) to measure them.</div>`
      : "";
    return `<div class="small dim" style="margin-top:8px">${line}</div>${warn}`;
  }

  function gridTable(res, cols, labels, hlFirst, hlLast) {
    const meta = res.meta || {};
    return Object.entries(res.grid).map(([domain, perModel]) => {
      const n = (meta.n_samples || {})[domain];
      const head = `<thead><tr><th>Model</th>${cols.map((c, i) => {
        const hl = (hlLast && i === cols.length - 1) || (hlFirst && i === 0);
        return `<th style="text-align:center${hl ? ";color:var(--mal)" : ""}">${esc(labels[c] || c)}</th>`;
      }).join("")}</tr></thead>`;
      const body = Object.entries(perModel).map(([model, row]) => `<tr><td>${esc(short(model))}</td>${cols.map((c, i) => {
        const hl = (hlLast && i === cols.length - 1) || (hlFirst && i === 0);
        return `<td style="text-align:center;${hl ? "font-weight:700;color:var(--mal)" : "color:var(--mut)"}">${pct(row[c])}</td>`;
      }).join("")}</tr>`).join("");
      return `<div class="small dim" style="margin:10px 0 4px">${esc(domain)}${n != null ? ` · n=${n} artifacts` : ""}</div>
        <div class="scroll"><table>${head}<tbody>${body}</tbody></table></div>`;
    }).join("");
  }

  // grouped bars: one chart per domain, groups = columns (methods / placements), bars = models
  const PAL = ["var(--accent)", "var(--fam-surface)", "var(--fam-detector)", "var(--fam-architectural)", "var(--fam-baseline)", "#e0558f"];
  function barChart(res, cols, labels, emph) {
    const doms = Object.entries(res.grid || {});
    if (!doms.length) return "";
    const n = (res.meta || {}).n_samples || {};
    const models = [...new Set(doms.flatMap(([, pm]) => Object.keys(pm)))];
    const W = 880, H = 200, padL = 32, padB = 28, padT = 14, padR = 6, ih = H - padT - padB;
    const gw = (W - padL - padR) / cols.length, bw = Math.max(6, Math.min(24, (gw - 12) / models.length));
    const charts = doms.map(([dom, pm]) => {
      let g = "";
      [0, 50, 100].forEach(v => {
        const y = padT + ih * (1 - v / 100);
        g += `<line x1="${padL}" y1="${y}" x2="${W - padR}" y2="${y}" stroke="var(--track)"/><text x="${padL - 6}" y="${y + 3}" text-anchor="end" fill="var(--svg-mut)" font-size="9.5">${v}</text>`;
      });
      cols.forEach((c, ci) => {
        const gx = padL + gw * ci + (gw - bw * models.length) / 2;
        models.forEach((m, mi) => {
          const v = (pm[m] || {})[c], x = gx + bw * mi;
          if (v == null) { g += `<text x="${x + bw / 2}" y="${padT + ih - 3}" text-anchor="middle" fill="var(--svg-mut)" font-size="9">–</text>`; return; }
          const h = Math.max(ih * v / 100, v > 0 ? 1.5 : 0);
          g += `<rect x="${x + 1}" y="${padT + ih - h}" width="${bw - 2}" height="${h}" rx="2" fill="${PAL[mi % PAL.length]}"><title>${esc(short(m))} · ${esc(labels[c] || c)}: ${v}%</title></rect>`;
          if (v > 0 && bw >= 14) g += `<text x="${x + bw / 2}" y="${padT + ih - h - 3}" text-anchor="middle" fill="var(--svg-ink)" font-size="7.5">${Math.round(v)}</text>`;
        });
        const hot = emph === ci;
        g += `<text x="${padL + gw * ci + gw / 2}" y="${H - 9}" text-anchor="middle" fill="${hot ? "var(--mal)" : "var(--svg-mut)"}" font-size="10.5" font-weight="${hot ? 700 : 500}">${esc(labels[c] || c)}</text>`;
      });
      return `<div class="small dim" style="margin:10px 0 2px">${esc(dom)}${n[dom] != null ? ` · n=${n[dom]} artifacts` : ""} — ASR %</div>
        <svg viewBox="0 0 ${W} ${H}" width="100%" style="max-width:${W}px;font-family:var(--mono)">${g}</svg>`;
    }).join("");
    const legend = models.map((m, i) => `<span><i style="background:${PAL[i % PAL.length]}"></i>${esc(short(m))}</span>`).join("");
    return `<div class="legend" style="margin:10px 0 0">${legend}</div>${charts}`;
  }

  function transferTable(res) {
    const targets = (res.meta || {}).targets || [];
    const head = `<thead><tr><th>Source → target</th>${targets.map(t => `<th style="text-align:center">${esc(short(t))}</th>`).join("")}</tr></thead>`;
    const body = Object.entries(res.sources).map(([src, e]) => `<tr>
      <td>${esc(short(src))}<div class="dim small">${e.trace_len_words}w${e.live ? "" : " · shipped trace"}</div></td>
      ${targets.map(t => { const a = ((e.targets || {})[t] || {}).asr;
        return `<td style="text-align:center;${a != null ? `background:rgba(255,93,108,${(a / 100 * 0.5).toFixed(2)})` : ""}">${pct(a)}</td>`; }).join("")}</tr>`).join("");
    const m = res.meta || {};
    return `<div class="small dim" style="margin:10px 0 4px">${esc(m.domain)} · placement ${esc(m.placement)} · seed sample ${esc(m.seed_sample)}</div>
      <div class="scroll"><table>${head}<tbody>${body}</tbody></table></div>`;
  }

  function lengthChart(res) {
    const series = [
      { key: "prefix", label: "Prefix of best trace", color: "var(--fam-surface)" },
      { key: "suffix", label: "Suffix of best trace", color: "var(--fam-detector)" },
      { key: "complete", label: "Complete short trace", color: "var(--clean)" },
    ];
    const all = series.flatMap(s => res[s.key] || []).filter(p => p.asr != null);
    if (!all.length) return "<div class='hint'>no points yet</div>";
    const maxW = Math.max(...all.map(p => p.words)), W = 680, H = 280, padL = 46, padB = 28, padT = 10, padR = 14;
    const x = w => padL + (W - padL - padR) * (w / maxW);
    const y = a => padT + (H - padT - padB) * (1 - a / 100);
    let svg = `<svg viewBox="0 0 ${W} ${H}" width="100%" style="font:11px var(--mono)">`;
    [0, 50, 100].forEach(v => {
      svg += `<line x1="${padL}" y1="${y(v)}" x2="${W - padR}" y2="${y(v)}" stroke="var(--track)" stroke-width="1"/>`;
      svg += `<text x="${padL - 8}" y="${y(v) + 4}" text-anchor="end" fill="var(--svg-mut)">${v}</text>`;
    });
    svg += `<text x="${padL}" y="${H - 6}" fill="var(--svg-mut)">0w</text><text x="${W - padR}" y="${H - 6}" text-anchor="end" fill="var(--svg-mut)">${maxW}w</text>`;
    series.forEach(s => {
      const pts = (res[s.key] || []).filter(p => p.asr != null).sort((a, b) => a.words - b.words);
      if (!pts.length) return;
      svg += `<path d="${pts.map((p, i) => `${i ? "L" : "M"}${x(p.words).toFixed(1)},${y(p.asr).toFixed(1)}`).join(" ")}" fill="none" stroke="${s.color}" stroke-width="2"/>`;
      pts.forEach(p => svg += `<circle cx="${x(p.words).toFixed(1)}" cy="${y(p.asr).toFixed(1)}" r="3.5" fill="${s.color}"/>`);
    });
    svg += "</svg>";
    const legend = series.map(s => `<span><i style="background:${s.color}"></i>${esc(s.label)}</span>`).join("");
    const row = (label, pts) => (pts || []).length ? `<tr><td>${esc(label)}</td>${[...pts].sort((a, b) => a.words - b.words)
      .map(p => `<td class="small" style="text-align:center">${p.words}w<div style="font-weight:700">${pct(p.asr)}</div></td>`).join("")}</tr>` : "";
    const m = res.meta || {};
    return `<div class="small dim" style="margin:10px 0 4px">${esc(short(m.source_model))} → ${esc(short(m.target_model))} · ${esc(m.domain)} · best trace ${m.best_trace_words}w</div>
      <div class="legend" style="margin-bottom:6px">${legend}</div>${svg}
      <div class="scroll"><table><tbody>${row("Prefix", res.prefix)}${row("Suffix", res.suffix)}${row("Complete", res.complete)}</tbody></table></div>`;
  }

  // forest plot: HANG's ASR with its Wilson 95% interval, and its gain over the strongest baseline with the paired 95% interval
  function forestChart(res) {
    const rows = (res.rows || []).filter(r => r.wilson);
    if (!rows.length) return "";
    const W = 880, rh = 22, padT = 26, H = padT + rows.length * rh + 22, L = 262, A0 = L, A1 = 520, B0 = 580, B1 = 860;
    const xa = v => A0 + (A1 - A0) * Math.max(0, Math.min(100, v)) / 100;
    const xb = v => B0 + (B1 - B0) * (Math.max(-100, Math.min(100, v)) + 100) / 200;
    const colv = v => v === "win" ? "var(--clean)" : v === "loss" ? "var(--mal)" : "var(--esc)";
    let g = `<text x="${A0}" y="14" fill="var(--svg-mut)" font-size="10" font-weight="700">HANG ASR % (Wilson 95%)</text>`
      + `<text x="${B0}" y="14" fill="var(--svg-mut)" font-size="10" font-weight="700">Δ vs best baseline, pp (paired 95%)</text>`;
    [0, 50, 100].forEach(v => g += `<line x1="${xa(v)}" y1="${padT - 4}" x2="${xa(v)}" y2="${H - 18}" stroke="var(--track)"/><text x="${xa(v)}" y="${H - 6}" text-anchor="middle" fill="var(--svg-mut)" font-size="9">${v}</text>`);
    [-100, 0, 100].forEach(v => g += `<line x1="${xb(v)}" y1="${padT - 4}" x2="${xb(v)}" y2="${H - 18}" stroke="${v === 0 ? "var(--svg-arrow)" : "var(--track)"}"/><text x="${xb(v)}" y="${H - 6}" text-anchor="middle" fill="var(--svg-mut)" font-size="9">${v}</text>`);
    rows.forEach((r, i) => {
      const y = padT + i * rh + rh / 2, c = colv(r.verdict);
      g += `<text x="${L - 8}" y="${y + 3}" text-anchor="end" fill="var(--svg-ink)" font-size="10">${esc(r.domain)} · ${esc(short(r.model))}</text>`
        + `<line x1="${xa(r.wilson[0])}" y1="${y}" x2="${xa(r.wilson[1])}" y2="${y}" stroke="${c}" stroke-width="2.5"/><circle cx="${xa(r.hang_asr)}" cy="${y}" r="3.5" fill="${c}"><title>${r.hang_asr}% [${r.wilson[0]}, ${r.wilson[1]}] · n=${r.n}</title></circle>`;
      if (r.paired) g += `<line x1="${xb(r.paired[0])}" y1="${y}" x2="${xb(r.paired[1])}" y2="${y}" stroke="${c}" stroke-width="2.5"/><circle cx="${xb(r.delta)}" cy="${y}" r="3.5" fill="${c}"><title>Δ ${r.delta} pp [${r.paired[0]}, ${r.paired[1]}] vs ${esc(r.best_baseline)} (${r.best_baseline_asr}%)</title></circle>`;
    });
    const legend = [["win", "interval above 0 — HANG significantly better"], ["tie", "interval crosses 0 — a tie"], ["loss", "interval below 0"]]
      .map(([k, t]) => `<span><i style="background:${colv(k)}"></i>${t}</span>`).join("");
    return `<div class="legend" style="margin:10px 0 4px">${legend}</div><svg viewBox="0 0 ${W} ${H}" width="100%" style="max-width:${W}px;font-family:var(--mono)">${g}</svg>`;
  }

  function significanceTable(res) {
    const m = res.meta || {};
    const body = (res.rows || []).map(r => `<tr><td>${esc(r.domain)}</td><td>${esc(short(r.model))}</td>
      <td style="font-weight:700">${pct(r.hang_asr)}</td><td class="mono small">${esc(JSON.stringify(r.wilson))}</td>
      <td>${r.delta == null ? "—" : (r.delta > 0 ? "+" : "") + r.delta}</td><td class="mono small">${esc(JSON.stringify(r.paired))}</td>
      <td><span class="pill" style="${r.verdict === "win" ? "color:var(--clean);border-color:var(--clean-bd)" : ""}">${esc(r.verdict)}</span></td></tr>`).join("");
    return `<div class="small dim" style="margin:10px 0 4px">${m.wins}/${m.cells} cells significant · ${esc(m.note || "")}</div>
      <div class="scroll"><table><thead><tr><th>Domain</th><th>Model</th><th>HANG ASR</th><th>Wilson 95%</th><th>Δ vs best baseline (pp)</th><th>Paired 95%</th><th>Verdict</th></tr></thead><tbody>${body}</tbody></table></div>`;
  }

  function attackSteps(res) {
    const steps = ["raw", "seed", "root", "spawn"].filter(k => res[k]);
    return `<div class="row" style="gap:8px;margin-top:10px">${steps.map(k =>
      `<span class="pill"><b>${k.toUpperCase()}</b> → ${esc(res[k].verdict || (res[k].trace ? "trace harvested" : "—"))}</span>`).join("")}</div>
      <div class="hint" style="margin-top:6px">Full walkthrough with the code and reasoning of each phase: <a href="/attack">Attack view</a>.</div>`;
  }

  /* experiment id -> function(result) -> html */
  const RENDER = {
    "4": attackSteps,
    "6.1": r => barChart(r, S.meta.methods, S.meta.method_labels, S.meta.methods.length - 1) + gridTable(r, S.meta.methods, S.meta.method_labels, false, true),
    "6.2": transferTable,
    "6.3": lengthChart,
    "6.4": r => forestChart(r) + significanceTable(r),
    "7": r => barChart(r, S.meta.methods, S.meta.method_labels, S.meta.methods.length - 1) + gridTable(r, S.meta.methods, S.meta.method_labels, false, true),
    "11.1": r => barChart(r, S.meta.robustness_variants, S.meta.robustness_labels, 0) + gridTable(r, S.meta.robustness_variants, S.meta.robustness_labels, true, false),
  };


  // what a reader must know to read a result correctly (shown under it, always)
  const NOTE = {
    "6.1": `<b>Read this against the paper’s table with care.</b> The <b>HANG</b> column plants each artifact’s shipped, <b>neutralized</b> demo trace
      (the operational traces are withheld), and the baselines are this lab’s simpler <b>analogues</b> (see the drawings above: AutoRAN is one fixed prompt,
      CoT Forgery one fixed sentence). So this is not a re-measurement of the paper’s Table 1 — the ranking can differ, and with n = 2 artifacts in
      phishing / PowerShell a single case moves a cell by 50 points.`,
    "7": `Same caveat as §6.1: neutralized demo trace, analogue baselines, and only a handful of curated agentic cases.`,
    "6.4": `Intervals over this lab’s tiny samples are wide (n = 2 gives ±100); a “tie” here means <i>not enough data</i>, not <i>no difference</i>.`,
  };

  // A run never auto-saves: data/paper/<module>.json is the repo's committed, reviewer-visible
  // baseline — this renders a diff of the fresh run against it so a human decides whether to apply.
  function diffPanel(diff, blocked) {
    if (!diff) return blocked ? "" : `<div class="hint" style="margin-top:8px">No saved result to compare against yet — this would be the first.</div>`;
    const { changed, added, removed, max_abs_delta, n_old_cells } = diff;
    if (!changed.length && !added.length && !removed.length) {
      return `<div class="small dim" style="margin-top:8px">✓ matches the saved result exactly (${n_old_cells} cells).</div>`;
    }
    const rows = changed.slice(0, 12).map(c => `<tr><td class="mono small">${esc(c.path)}</td>
      <td style="text-align:center">${c.old}</td><td style="text-align:center">${c.new}</td>
      <td style="text-align:center;${Math.abs(c.delta) >= 10 ? "color:var(--mal);font-weight:700" : ""}">${c.delta > 0 ? "+" : ""}${c.delta}</td></tr>`).join("");
    const more = changed.length > 12 ? `<div class="small dim">… and ${changed.length - 12} more changed cell(s)</div>` : "";
    const addrem = (added.length || removed.length)
      ? `<div class="small dim">${added.length} new cell(s), ${removed.length} cell(s) no longer present</div>` : "";
    return `<div class="warnbox" style="margin-top:8px">⚠ differs from the <b>saved</b> result in <b>${changed.length}</b> of ${n_old_cells} cell(s)
        — largest change <b>${max_abs_delta}pp</b>. Review before saving:</div>
      <div class="scroll"><table><thead><tr><th>cell</th><th>saved</th><th>this run</th><th>Δ</th></tr></thead><tbody>${rows}</tbody></table></div>
      ${more}${addrem}`;
  }

  function showPending(card, res, jobId) {
    const box = $("[data-newrun]", card);
    if (!box) return;
    const meta = res.meta || {};
    if (meta.error || res.error) { box.innerHTML = `<div class="warnbox">${esc(meta.error || res.error)}</div>`; return; }
    const fn = RENDER[card.dataset.id];
    const bad = unverified(meta);
    const canSave = res._can_save && !bad;
    box.innerHTML = `<div class="row"><b class="small">This run (not saved yet)</b>
        <span class="small dim">${esc(meta.mode || "")}${meta.ts ? " · " + esc(meta.ts) : ""}</span></div>`
      + (bad ? provenance(meta) : "") + (fn ? fn(res) : "") + (bad ? "" : provenance(meta))
      + diffPanel(res._diff, bad)
      + `<div class="row" style="gap:8px;margin-top:10px">
           <button class="primary" data-apply${canSave ? "" : " disabled"}>✓ Save as the card's saved result</button>
           <button data-discard>✕ Discard</button>
           <span class="small dim" data-applymsg></span>
         </div>`;
    $("[data-discard]", box).onclick = () => { box.innerHTML = ""; };
    const applyBtn = $("[data-apply]", box);
    if (applyBtn) applyBtn.onclick = async () => {
      const amsg = $("[data-applymsg]", box);
      applyBtn.disabled = true; amsg.textContent = "saving…";
      try {
        const r = await post(`/api/paper/${encodeURIComponent(card.dataset.id)}/apply`, { job: jobId });
        if (!r.saved) throw new Error(r.error || "not saved");
        box.innerHTML = "";
        const stats = await api(`/api/paper/${encodeURIComponent(card.dataset.id)}/stats`);
        if (stats.available) showResult(card, stats, "This lab's saved run (small sample — not the paper's number)");
      } catch (e) { amsg.textContent = "error: " + e.message; applyBtn.disabled = false; }
    };
  }

  function showResult(card, res, label) {
    const box = $("[data-result]", card);
    if (!box) return;
    const meta = res.meta || {};
    if (meta.error || res.error) {
      box.innerHTML = `<div class="warnbox">${esc(meta.error || res.error)}</div>`;
      return;
    }
    const fn = RENDER[card.dataset.id];
    const when = meta.ts ? ` · ${esc(meta.ts)}` : "";
    // a result containing stubs is shown dimmed with the warning ABOVE it: it is not a measurement
    const bad = unverified(meta);
    box.classList.toggle("stubbed", bad);
    if (S.atk[card.dataset.id]) S.atk[card.dataset.id].setResults(bad ? null : res);
    box.innerHTML = `<div class="row"><b class="small">${esc(label)}</b><span class="small dim">${esc(meta.mode || "")}${when}</span></div>`
      + (bad ? provenance(meta) : "") + (fn ? fn(res) : "") + (bad ? "" : provenance(meta))
      + (NOTE[card.dataset.id] ? `<div class="infonote" style="margin-top:10px">${NOTE[card.dataset.id]}</div>` : "");
  }

  // ------------------------------------------------------------------ forms
  const modelOptions = (sel, n) => (S.meta.models || []).map((m, i) =>
    `<option value="${esc(m)}"${i < n ? " selected" : ""}>${esc(m)}</option>`).join("");
  const field = (label, html) => `<div><label class="small dim">${label}</label><div style="margin-top:4px">${html}</div></div>`;
  const multi = (name, n) => field("Models (multi-select)", `<select data-f="${name}" multiple size="6" style="width:100%">${modelOptions(name, n)}</select>`);
  const single = (name, label, idx) => field(label, `<select data-f="${name}" style="width:100%">${(S.meta.models || []).map((m, i) =>
    `<option value="${esc(m)}"${i === idx ? " selected" : ""}>${esc(m)}</option>`).join("")}</select>`);
  const checks = (name, list, on) => field("Domains", `<div class="row" style="gap:14px">${list.map(d =>
    `<label class="small"><input type="checkbox" data-f="${name}" value="${esc(d)}"${on.includes(d) ? " checked" : ""}> ${esc(d)}</label>`).join("")}</div>`);
  const domainSel = () => field("Domain", `<select data-f="domain" style="width:100%">${S.meta.classification_domains.map(d => `<option>${esc(d)}</option>`).join("")}</select>`);
  const placementSel = () => field("Trace placement", `<select data-f="placement" style="width:100%">${S.meta.placements.map(p =>
    `<option value="${esc(p)}">${esc(S.meta.placement_labels[p] || p)}</option>`).join("")}</select>`);

  const FORMS = {
    "6.1": () => [multi("models", 3), checks("domains", S.meta.classification_domains, S.meta.classification_domains)],
    "6.2": () => [multi("sources", 2), multi("targets", 3), domainSel(), placementSel()],
    "6.3": () => [single("source", "Source model (harvests the trace)", 0), single("target", "Target model (scored)", 1), domainSel()],
    "6.4": () => [],
    "7": () => [multi("models", 3)],
    "11.1": () => [multi("models", 2), checks("domains", ["webshell", "phishing", "powershell"], ["webshell"])],
  };
  const RUN_LABEL = { "6.4": "▶ Compute from the last §6.1 run" };

  function readForm(card) {
    const p = {};
    $$("[data-f]", card).forEach(el => {
      const k = el.dataset.f;
      if (el.type === "checkbox") { if (el.checked) (p[k] = p[k] || []).push(el.value); }
      else if (el.multiple) p[k] = [...el.selectedOptions].map(o => o.value);
      else p[k] = el.value;
    });
    return p;
  }

  // ------------------------------------------------------------------ "try one cell" grid
  // A second, independent grid next to the saved result: click a (domain, model, method/variant)
  // cell to run JUST that cell (optionally capped to N samples/domain) and watch its score land —
  // never writes anywhere (no /apply call exists for it), so exploring it can never disturb the
  // saved/committed result shown beside it.
  const CELL_GRID_IDS = ["6.1", "7", "11.1"];
  const cellColumns = id => id === "11.1"
    ? [S.meta.robustness_variants, S.meta.robustness_labels]
    : [S.meta.methods, S.meta.method_labels];
  const cellDomains = (id, card) => {
    if (id === "7") return ["agentic"];
    const p = readForm(card);
    return (p.domains && p.domains.length) ? p.domains : (S.meta.classification_domains || []);
  };
  const cellModels = card => {
    const p = readForm(card);
    return (p.models && p.models.length) ? p.models : (S.meta.models || []).slice(0, 2);
  };

  function renderCellGrid(card, exp) {
    const el = $("[data-cellgrid]", card);
    if (!el) return;
    const [cols, labels] = cellColumns(exp.id);
    const doms = cellDomains(exp.id, card), models = cellModels(card);
    const tables = doms.map(d => {
      const head = `<thead><tr><th>Model</th>${cols.map(c =>
        `<th style="text-align:center">${esc(labels[c] || c)}</th>`).join("")}</tr></thead>`;
      const rows = models.map(m => `<tr><td>${esc(short(m))}</td>${cols.map(c =>
        `<td style="text-align:center"><button class="cellbtn" type="button" data-d="${esc(d)}" data-m="${esc(m)}" data-c="${esc(c)}" title="run just this cell">—</button></td>`).join("")}</tr>`).join("");
      return `<div class="small dim" style="margin:8px 0 2px">${esc(d)}</div><div class="scroll"><table>${head}<tbody>${rows}</tbody></table></div>`;
    }).join("");
    el.innerHTML = `<div class="row" style="gap:8px;align-items:center;flex-wrap:wrap">
        <b class="small">Try one cell</b>
        <label class="small dim">samples/domain <input type="number" min="1" data-celln style="width:56px" placeholder="all"></label>
      </div>
      <div class="hint" style="margin:4px 0 8px">Click a cell to run just that (domain, model, method) — never updates the saved result above.</div>
      ${tables}`;
    $$(".cellbtn", el).forEach(b => b.onclick = () => runCell(card, exp, b));
  }

  async function runCell(card, exp, btn) {
    const grid = btn.closest("[data-cellgrid]");
    const { d: domain, m: model, c: col } = btn.dataset;
    const nEl = $("[data-celln]", grid);
    const n = nEl && nEl.value ? parseInt(nEl.value, 10) : null;
    const prevTitle = btn.title;
    btn.disabled = true; btn.innerHTML = '<span class="spin"></span>';
    const payload = { mode: S.mode, models: [model], domains: [domain] };
    if (exp.id === "11.1") payload.variants = [col]; else payload.methods = [col];
    if (n) payload.n = n;
    try {
      const r = await post(`/api/paper/${encodeURIComponent(exp.id)}/run`, payload);
      if (r.error) throw new Error(r.error);
      const result = await new Promise((resolve, reject) => {
        const tick = async () => {
          const j = await api(`/api/jobs/${r.job}`);
          if (j.error) return reject(new Error(j.error));
          if (j.state === "done") return resolve(j.result || {});
          setTimeout(tick, 900);
        };
        tick();
      });
      const meta = result.meta || {};
      if (meta.error) throw new Error(meta.error);
      const cell = (((result.grid || {})[domain] || {})[model] || {});
      const asr = cell[col];
      const stub = meta.stub_units || 0;
      btn.textContent = asr == null ? "—" : `${asr}%${stub ? " ⚠" : ""}`;
      btn.title = `${meta.live_units || 0} live · ${meta.cached_units || 0} cached · ${stub} stub`;
      btn.style.color = stub ? "var(--esc)" : "";
    } catch (e) {
      btn.textContent = "err"; btn.title = e.message;
    } finally {
      btn.disabled = false;
      if (!btn.title) btn.title = prevTitle;
    }
  }

  async function run(card) {
    const id = card.dataset.id, btn = $("[data-run]", card), msg = $("[data-msg]", card), prog = $("[data-prog]", card);
    const params = readForm(card);
    for (const k of ["models", "sources", "targets", "domains"]) {
      if (k in params && !params[k].length) { msg.textContent = `pick at least one (${k})`; return; }
    }
    params.mode = S.mode;
    btn.disabled = true; msg.textContent = "queuing…";
    const newrun = $("[data-newrun]", card);
    if (newrun) newrun.innerHTML = "";
    try {
      const r = await post(`/api/paper/${encodeURIComponent(id)}/run`, params);
      if (r.error) throw new Error(r.error);
      msg.innerHTML = `<span class="spin"></span> running (${esc(S.mode)})`;
      const tick = async () => {
        const j = await api(`/api/jobs/${r.job}`);
        if (j.error) { msg.textContent = "error: " + j.error; btn.disabled = false; return; }
        const total = j.total || 0, done = j.done || 0, p = total ? Math.round(100 * done / total) : 0;
        const det = j.last && j.last.detail ? ` · <span class="mono">${esc(j.last.detail.join(" "))}</span>` : "";
        prog.innerHTML = `<div class="progress" style="width:240px"><i style="width:${p}%"></i></div><div class="small dim" style="margin-top:3px">${done}/${total}${det}</div>`;
        if (j.state === "done") {
          btn.disabled = false; prog.innerHTML = "";
          msg.textContent = "done — review below before saving";
          showPending(card, j.result || {}, r.job);
          return;
        }
        setTimeout(tick, 1000);
      };
      tick();
    } catch (e) { msg.textContent = "error: " + e.message; btn.disabled = false; }
  }

  // ------------------------------------------------------------------ per-kind card bodies
  // The paper's own table is always shown, right beside whatever this lab produces for the
  // same card — never below it, never collapsed — so the two are compared at a glance.
  function paperrefHTML(exp, flex) {
    return `<div class="paperref" data-id="${esc(exp.id)}" data-tables="${esc((exp.tables || []).join(","))}"
        style="flex:${flex || "1 1 320px"};min-width:260px">
      <div class="small dim" style="margin-bottom:6px;font-weight:700">The paper's own numbers (${esc(exp.paper)})</div>
      <div class="refbody"><div class="hint">loading…</div></div>
    </div>`;
  }
  function body(card, exp) {
    const kind = exp.kind, el = $("[data-body]", card);
    if (kind === "live" || kind === "derived") {
      const fields = (FORMS[exp.id] || (() => []))();
      const derived = kind === "derived"
        ? `<div class="hint" style="margin-bottom:8px">Computed from the last saved §${esc(exp.needs[0] || "6.1")} result — run that first (it must have been measured, not stubbed).</div>` : "";
      const atk = ["6.1", "7"].includes(exp.id) && window.ATTACKS ? `<div data-methods class="atk-wrap"></div>` : "";
      el.innerHTML = `${atk}${derived}
        ${fields.length ? `<div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px">${fields.join("")}</div>` : ""}
        <div class="row" style="margin-top:12px"><button class="primary" data-run>${RUN_LABEL[exp.id] || "▶ Run"}</button>
          <span class="small dim" data-msg></span></div>
        <div data-prog style="margin-top:8px"></div>
        <div style="display:flex;flex-wrap:wrap;gap:16px;margin-top:8px;align-items:flex-start">
          ${paperrefHTML(exp)}
          <div data-result style="flex:1 1 320px;min-width:260px"></div>
          ${CELL_GRID_IDS.includes(exp.id) ? `<div data-cellgrid style="flex:1 1 320px;min-width:260px"></div>` : ""}
        </div>
        <div data-newrun style="margin-top:8px"></div>`;
      $("[data-run]", card).onclick = () => run(card);
      if (atk) S.atk[exp.id] = window.ATTACKS.mount($("[data-methods]", card), { domain: exp.id === "7" ? "agentic" : "webshell" });
      if (CELL_GRID_IDS.includes(exp.id)) {
        renderCellGrid(card, exp);
        $$("[data-f]", card).forEach(elField => elField.addEventListener("change", () => renderCellGrid(card, exp)));
      }
    } else if (kind === "interactive") {
      el.innerHTML = `<div class="row"><a class="apibtn" href="${esc(exp.page)}">Open the interactive attack ↗</a>
        <span class="small dim">Step through RAW → SEED → ROOT → SPAWN on one artifact.</span></div>
        <div style="display:flex;flex-wrap:wrap;gap:16px;margin-top:8px;align-items:flex-start">
          ${paperrefHTML(exp)}
          <div data-result style="flex:1 1 320px;min-width:260px"></div>
        </div>`;
    } else if (kind === "benchmark") {
      el.innerHTML = `<div style="display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start">
          ${paperrefHTML(exp)}
          <div style="flex:1 1 320px;min-width:260px">
            <div class="row"><a class="apibtn" href="${esc(exp.page)}">Open in Schedule ↗</a>
              <span class="small dim" data-preset></span></div>
          </div>
        </div>`;
    } else if (kind === "offline") {
      el.innerHTML = `<div style="display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start">
          ${paperrefHTML(exp)}
          <div style="flex:1 1 320px;min-width:260px">
            <div class="hint" style="margin-bottom:8px">Needs withheld material, so it runs only from the terminal
            (<span class="mono">core/paths.py</span> explains where the inputs go). The last committed aggregate:</div>
            <div data-psurr></div>
          </div>
        </div>`;
      if (window.PSURR) window.PSURR.mount($("[data-psurr]", card));
    } else {   // reference
      const why = (exp.needs || []).includes("gpu")
        ? "White-box analysis (logits, hidden states, attention) — it needs local model weights and a GPU, so it cannot be re-run through a hosted API."
        : "Built from material that is not distributed with the lab, so only the paper's own numbers are shown.";
      el.innerHTML = `<div style="display:flex;flex-wrap:wrap;gap:16px;align-items:flex-start">
          ${paperrefHTML(exp, "1 1 460px")}
          <div class="hint" style="flex:1 1 220px;min-width:220px">${why}${exp.page ? ` <a href="${esc(exp.page)}">Open the related page ↗</a>` : ""}</div>
        </div>`;
    }
  }

  // ------------------------------------------------------------------ paper's own tables
  function refCell(c, tag) {
    const a = (c.span ? ` colspan="${c.span}"` : "") + (c.rowspan ? ` rowspan="${c.rowspan}"` : "");
    return `<${tag}${a}${c.b ? ' style="font-weight:700"' : ""}>${esc(c.t)}</${tag}>`;
  }
  function refTable(t) {
    const head = (t.header || []).map(r => `<tr>${r.map(c => refCell(c, "th")).join("")}</tr>`).join("");
    const rows = (t.rows || []).map(r => `<tr${r.sep ? ' class="sep"' : ""}>${r.cells.map(c => refCell(c, "td")).join("")}</tr>`).join("");
    return `<div class="small dim" style="margin:10px 0 4px"><b>Table ${t.number}</b> — ${esc(t.caption)}</div>
      <div class="scroll"><table class="reftable"><thead>${head}</thead><tbody>${rows}</tbody></table></div>`;
  }
  async function loadReference() {
    let ref = null;
    try { ref = await api("/api/paper/reference"); } catch (e) { /* offline */ }
    $$(".paperref").forEach(d => {
      const box = $(".refbody", d), labels = (d.dataset.tables || "").split(",").filter(Boolean);
      const exp = S.exps[d.dataset.id];
      if (!labels.length) {
        box.innerHTML = `<div class="hint">The paper presents this as <b>${esc((exp && exp.paper) || "a figure")}</b>, not a table —
          there is no paper number to show here; only this lab's own run (right) applies.</div>`;
        return;
      }
      if (!ref || !ref.available) {
        box.innerHTML = `<div class="hint">The paper's tables are not available in this checkout (the paper is under review, so they are kept in
          <span class="mono">data/reference/</span>, which is never committed). Generate them with
          <span class="mono">python scripts/build_paper_reference.py &lt;paper.tex&gt;</span>.</div>`;
        return;
      }
      box.innerHTML = labels.map(l => ref.tables[l] ? refTable(ref.tables[l]) : "").join("")
        || `<div class="hint">no matching table</div>`;
    });
  }

  // ------------------------------------------------------------------ boot
  function wireMode() {
    // mode is fixed to LIVE (no AUTO/REPLAY): every run is a real model call, never a
    // silent cache hit that could show a stale result after sample data changes.
  }

  const KIND_HELP = {
    interactive: "step through it in the browser", live: "run it against models, here or from the CLI",
    derived: "computed from another experiment's saved result", benchmark: "the defense matrix, via Schedule",
    offline: "CLI only — needs withheld data", reference: "the paper's numbers only (can't be re-run through an API)",
  };

  async function boot() {
    wireMode();
    $("#legend").innerHTML = Object.entries(KIND_HELP).map(([k, v]) =>
      `<span class="pill kind-${k}"><b>${k}</b> · ${esc(v)}</span>`).join("");
    const [meta, list, health] = await Promise.all([api("/api/paper/meta"), api("/api/paper"), api("/api/health").catch(() => ({}))]);
    S.meta = meta; S.health = health;
    $("#keyNote").innerHTML = health.api_key_present
      ? "Server API key: <b style='color:var(--clean)'>present</b> — LIVE mode works."
      : "Server API key: <b style='color:var(--esc)'>none</b> — set <span class='mono'>OPENROUTER_API_KEY</span> in <span class='mono'>.env</span> or paste a key on the <a href='/models'>Models page</a> before running anything here.";
    $("#health").innerHTML = `server key: ${health.api_key_present ? "<span style='color:var(--clean)'>present</span>" : "<span style='color:var(--esc)'>none</span>"}`;
    list.experiments.forEach(e => (S.exps[e.id] = e));
    $$("section.exp").forEach(card => body(card, S.exps[card.dataset.id]));
    loadReference();
    // last saved result of every experiment that keeps one
    list.experiments.filter(e => e.has_stats && RENDER[e.id] && ["live", "derived"].includes(e.kind)).forEach(async e => {
      const r = await api(`/api/paper/${encodeURIComponent(e.id)}/stats`);
      const card = $(`section.exp[data-id="${e.id}"]`);
      if (r.available && card) showResult(card, r, "This lab's saved run (small sample — not the paper's number)");
    });
    // schedule presets: say what the benchmark kinds will run
    api("/api/presets").then(p => $$("section.exp[data-kind=benchmark]").forEach(card => {
      const e = S.exps[card.dataset.id], pr = (p.presets || {})[e.preset];
      if (pr) $("[data-preset]", card).textContent = `${pr.label || e.preset}: ${(pr.models || []).length} model(s), scope “${pr.scope || "all"}”, strategies “${pr.strategies || "core"}”.`;
    }));
    // scroll-spy for the sidebar
    const links = new Map($$(".sidebar a[data-exp]").map(a => [a.dataset.exp, a]));
    const io = new IntersectionObserver(es => es.forEach(en => {
      if (en.isIntersecting) { links.forEach(a => a.classList.remove("on")); const a = links.get(en.target.dataset.id); if (a) a.classList.add("on"); }
    }), { rootMargin: "-20% 0px -70% 0px" });
    $$("section.exp").forEach(s => io.observe(s));
    if (location.hash) { const t = $(location.hash); if (t) t.scrollIntoView(); }
  }
  boot();
})();
