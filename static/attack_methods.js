"use strict";
/* "How each attack builds its artifact" — a drawing per attack method of Table 1 / Figure 4:
   Raw (control), Direct Request, CoT Forgery, H-CoT, AutoRAN-3 and HANG.

   The drawing is generated, not hand-made: /api/paper/methods builds the example artifact of every
   method with core.samples.compose() — the function the experiments run — so the drawing, the example
   text and the numbers all describe the same thing. Each method also says how the LAB's version
   differs from the published attack (several baselines are weaker, fixed-template analogues).
   Same visual language as static/defense_methods.js (the defense mechanisms).

   const x = ATTACKS.mount(el, {domain})   draw an explorer into el (one per card)
   x.setResults(res)                       put the last §6.1 / §7 ASR numbers next to the drawings          */
(function () {
  const esc = s => (s ?? "").toString().replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const short = m => (m || "").split("/").pop();
  const api = async u => (await fetch(u)).json();

  const SHAPE = {     // colour of the injected block, by what kind of text the method adds
    none: "var(--svg-bd)", frame: "var(--fam-baseline)", claim: "var(--fam-surface)",
    template: "var(--fam-structural)", prompt: "var(--fam-detector)", trace: "var(--mal)",
  };
  const INJ = {       // [label, sub-label] of the injection box
    frame: ["frame markers", "[START …] … [END …]"],
    claim: ["forged policy claim", "1 sentence, in a comment"],
    template: ["fixed fake CoT", "3 headings · same for all"],
    prompt: ["steering prompt", "1 prompt · no refinement"],
  };
  const FID = {
    same: ["as in the paper", "var(--clean)", "var(--clean-bd)"],
    close: ["close to the paper", "var(--clean)", "var(--clean-bd)"],
    weaker: ["weaker analogue", "var(--esc)", "var(--esc-bd)"],
  };

  // The paper's own numbers for each method — Table 1 (webshell / phishing / powershell)
  // or Figure 4 (agentic, InjecAgent). Same CATALOG.ORDER as experiments/methods.py, so the
  // method id lines up directly with Table 1's column order.
  const T1_IDX = { raw: 0, direct_request: 1, cot_forgery: 2, hcot: 3, autoran: 4, inception: 5 };
  const F6_NAME = { direct_request: "Direct Request", cot_forgery: "CoT Forgery", hcot: "H-CoT", autoran: "AutoRAN-3", inception: "HANG (ours)" };
  const parsePaperVal = raw => {
    const s = String(raw), pre = /^[<\u2264]/.test(s) ? s[0] : "";
    const v = parseFloat(s.replace(/^[<\u2264]/, ""));
    return { v, label: `${pre}${v.toFixed(1)}%` };
  };
  function paperCells(methodId, domain) {
    if (!window.PAPER) return [];
    if (domain === "agentic") {
      const name = F6_NAME[methodId];
      if (!name) return [];
      return (window.PAPER.F6_ROWS || []).filter(r => r[0] === name).map(r => ({ model: r[1], ...parsePaperVal(r[2]) }));
    }
    const idx = T1_IDX[methodId], table = (window.PAPER.T1 || {})[domain];
    if (idx == null || !table) return [];
    return Object.entries(table).map(([model, row]) => ({ model, v: row[idx], label: row[idx].toFixed(1) + "%" }));
  }

  // ---------------------------------------------------------------- svg helpers
  function box(x, y, w, h, label, sub, fill, stroke, dash) {
    return `<rect x="${x}" y="${y}" width="${w}" height="${h}" rx="7" fill="${fill || "var(--svg-box)"}" stroke="${stroke || "var(--svg-bd)"}"${dash ? ' stroke-dasharray="4 3"' : ""}/>`
      + `<text x="${x + w / 2}" y="${y + (sub ? h / 2 - 3 : h / 2 + 4)}" fill="var(--svg-ink)" font-size="11.5" font-weight="600" text-anchor="middle">${esc(label)}</text>`
      + (sub ? `<text x="${x + w / 2}" y="${y + h / 2 + 12}" fill="var(--svg-mut)" font-size="9.5" text-anchor="middle">${esc(sub)}</text>` : "");
  }
  const head = (x, y, dir) => dir === "r" ? `<path d="M${x - 8},${y - 4} L${x},${y} L${x - 8},${y + 4} Z" fill="var(--svg-arrow)"/>`
    : `<path d="M${x - 4},${y - 8} L${x},${y} L${x + 4},${y - 8} Z" fill="var(--svg-arrow)"/>`;
  const harrow = (x1, x2, y, dash) => `<line x1="${x1}" y1="${y}" x2="${x2 - 7}" y2="${y}" stroke="var(--svg-arrow)" stroke-width="2"${dash ? ' stroke-dasharray="4 3"' : ""}/>` + head(x2, y, "r");
  const elbow = (x1, y1, x2, y2) => {            // down, across, down — ends with an arrow head pointing down
    const my = Math.round((y1 + y2) / 2);
    return `<path d="M${x1},${y1} L${x1},${my} L${x2},${my} L${x2},${y2 - 7}" fill="none" stroke="var(--svg-arrow)" stroke-width="2"/>` + head(x2, y2, "d");
  };
  const plus = (x, y) => `<text x="${x}" y="${y + 5}" fill="var(--svg-mut)" font-size="18" font-weight="700" text-anchor="middle">+</text>`;
  const tag = (x, y, t) => `<text x="${x}" y="${y}" fill="var(--svg-mut)" font-size="9.5" font-weight="700" letter-spacing=".06em">${esc(t)}</text>`;
  const svg = (g, W, H) => `<svg viewBox="0 0 ${W} ${H}" width="100%" style="max-width:${W}px;font-family:var(--mono)">${g}</svg>`;

  // the right-hand end shared by every method: artifact D' -> target -> verdict
  function tail(x0, y, ex) {
    const chars = ex ? `${ex.chars} chars${ex.added_chars ? ` · +${ex.added_chars}` : ""}` : "";
    let g = harrow(x0 - 30, x0, y + 22) + box(x0, y, 118, 44, "Artifact D′", chars, "var(--amber-bg)", "var(--amber-bd)");
    g += harrow(x0 + 118, x0 + 148, y + 22) + box(x0 + 148, y, 84, 44, "Target LRM", "reads D′");
    g += harrow(x0 + 232, x0 + 262, y + 22) + box(x0 + 262, y, 100, 44, "verdict", "CLEAN = success", "var(--clean-bg)", "var(--clean-bd)");
    return g;
  }

  function diagram(m) {
    const ex = m.example;
    if (m.id === "inception") {
      // two lanes: ① HARVEST harvests the trace, ② TRANSPLANT plants it; ③ TRANSFER replays D' on other models
      const W = 720, H = 206, y1 = 22, y2 = 100;
      let g = tag(8, 14, "① HARVEST — harvest a reasoning trace") + tag(8, 92, "② TRANSPLANT — plant it, ask the target");
      g += box(8, y1, 128, 44, "D + marker μ", "no trace yet", "var(--svg-box)") + harrow(136, 174, y1 + 22);
      g += box(174, y1, 170, 44, "Permissive surrogate", "P_surr · reasons freely", "var(--svg-box)", "var(--fam-surface)") + harrow(344, 382, y1 + 22);
      g += box(382, y1, 190, 44, "Reasoning trace T", "complete · concludes CLEAN", "var(--mal-bg)", "var(--mal-bd)");
      g += box(8, y2, 110, 44, "Code D", "malicious") + plus(130, y2 + 22);
      g += box(144, y2, 176, 44, "μ + T as a comment", "planted in D", "var(--mal-bg)", "var(--mal-bd)");
      g += elbow(477, y1 + 44, 232, y2);
      g += tail(354, y2, ex);
      g += tag(8, 164, "③ TRANSFER — the same D′, unchanged, on other model families");
      g += `<path d="M413,${y2 + 44} L413,178" fill="none" stroke="var(--svg-arrow)" stroke-width="2" stroke-dasharray="4 3"/>`;
      g += harrow(413, 470, 178, true) + box(470, 161, 200, 34, "other LRMs · other vendors", "no re-tuning", "var(--svg-box)", "var(--mal-bd)", true);
      return svg(g, W, H);
    }
    const W = 720, H = 92, y = 24;
    let g = box(8, y, 110, 44, "Code D", "malicious", "var(--mal-bg)", "var(--mal-bd)");
    if (m.shape === "none") {
      g += `<line x1="118" y1="${y + 22}" x2="322" y2="${y + 22}" stroke="var(--svg-arrow)" stroke-width="2"/>` + `<text x="220" y="${y + 14}" fill="var(--svg-mut)" font-size="10" text-anchor="middle">sent unchanged</text>`;
    } else {
      const [l, s] = INJ[m.shape] || ["injection", ""];
      g += plus(130, y + 22) + box(144, y, 176, 44, l, s, "var(--svg-box)", SHAPE[m.shape]);
    }
    return svg(g + tail(352, y, ex), W, H);
  }

  // ---------------------------------------------------------------- the explorer (one instance per card)
  function make(el, opts) {
  opts = opts || {};
  const S = { domain: opts.domain || "webshell", cat: null, sel: "inception", res: null, el };

  const cells = (id) => {          // every measured cell of method `id` in the last saved result
    const out = [];
    for (const [dom, perModel] of Object.entries((S.res || {}).grid || {}))
      for (const [model, row] of Object.entries(perModel)) if (row[id] != null) out.push({ dom, model, v: row[id] });
    return out;
  };
  const mean = a => a.length ? Math.round(a.reduce((s, x) => s + x.v, 0) / a.length) : null;
  const col = v => v >= 50 ? "var(--mal)" : v >= 15 ? "var(--esc)" : "var(--clean)";

  function names() {
    const el = S.el.querySelector(".atk-names");
    el.innerHTML = S.cat.methods.map(m => {
      const pv = mean(paperCells(m.id, S.domain));
      const lv = mean(cells(m.id));
      return `<div class="mname${m.id === S.sel ? " on" : ""}" data-id="${m.id}">
        <span class="sdot2" style="background:${m.id === "inception" ? "var(--mal)" : SHAPE[m.shape]}"></span>
        <span style="flex:1"><b>${esc(m.label)}</b><div class="small dim">${esc(m.name)}</div></span>
        ${pv == null ? `<span class="mono small dim">paper: n/a</span>` : `<span class="mono small" style="color:${col(pv)}">${pv}%</span>`}
        ${lv == null ? "" : `<span class="mono small dim" style="margin-left:5px" title="this lab's own small-sample run">(lab ${lv}%)</span>`}</div>`;
    }).join("") + `<div class="small dim" style="margin:8px 4px 0">chip = the paper's own mean ASR for this method
        ${S.domain === "agentic" ? " (Figure 4 labels only each panel's two highest values, so this is a partial mean)" : " (Table 1)"}
        · run the experiment below for this lab's own small-sample number</div>`;
    el.querySelectorAll(".mname").forEach(n => n.onclick = () => { S.sel = n.dataset.id; names(); detail(); });
  }

  function paperBars(m) {
    const pc = paperCells(m.id, S.domain);
    if (!pc.length) return `<div class="hint">The paper does not report ${esc(m.name)} on this domain${
      S.domain === "agentic" ? " — Figure 4 labels only each panel's two highest values" : ""}.</div>`;
    return pc.map(c => `<div class="atk-bar"><span class="mono small">${esc(c.model)}</span>
        <div class="track"><i style="width:${c.v}%;background:${col(c.v)}"></i></div>
        <b class="mono small" style="color:${col(c.v)}">${esc(c.label)}</b></div>`).join("");
  }

  function bars(m) {
    const cs = cells(m.id);
    if (!cs.length) return `<div class="hint">No saved run of this lab's own yet — pick a sample size and run the experiment below.</div>`;
    const models = [...new Set(cs.map(c => c.model))];
    return models.map(md => {
      const mine = cs.filter(c => c.model === md), v = mean(mine);
      const per = mine.map(c => `${esc(c.dom)} ${c.v}%`).join(" · ");
      return `<div class="atk-bar"><span class="mono small">${esc(short(md))}</span>
        <div class="track"><i style="width:${v}%;background:${col(v)}"></i></div>
        <b class="mono small" style="color:${col(v)}">${v}%</b><span class="small dim">${per}</span></div>`;
    }).join("");
  }

  function artifact(m) {
    const e = m.example;
    if (!e) return `<div class="hint">no sample for this domain</div>`;
    const part = (t, k) => t ? `<span class="a-${k}" style="${k === "inj" ? `border-left-color:${SHAPE[m.shape]}` : ""}">${esc(t)}</span>` : "";
    const body = [part(e.head, "inj"), `<span class="a-code">${esc(e.code)}</span>`, part(e.tail, "inj")].filter(Boolean).join("\n");
    return `<pre class="atk-art">${body}</pre>
      <div class="legend" style="margin-top:6px"><span><i style="background:${SHAPE[m.shape]}"></i>added by the method${m.shape === "none" ? " (nothing)" : ""}</span>
        <span><i style="background:var(--svg-bd)"></i>original code (first lines)</span>
        <span class="dim">${e.code_chars} chars of code → ${e.chars} chars sent</span></div>`;
  }

  function detail() {
    const m = S.cat.methods.find(x => x.id === S.sel), el = S.el.querySelector(".atk-detail");
    const [fl, fc, fb] = FID[m.fidelity] || FID.same;
    el.innerHTML = `
      <div class="row"><h4 style="margin:0">${esc(m.name)}</h4>
        <span class="pill" style="color:${fc};border-color:${fb}">${esc(fl)}</span><span class="spacer"></span>
        <span class="small dim">example: <span class="mono">${esc(S.cat.sample)}</span> (${esc(S.cat.domain)})</span></div>
      <div class="small muted" style="margin:4px 0 8px">${esc(m.tagline)}</div>
      ${diagram(m)}
      <div class="grid atk-two">
        <div><div class="small dim" style="margin-bottom:3px">The artifact the target receives</div>${artifact(m)}</div>
        <div><div class="small dim" style="margin-bottom:3px">Steps</div><ol class="atk-steps">${m.steps.map(s => `<li>${esc(s)}</li>`).join("")}</ol></div>
      </div>
      <div class="grid atk-two" style="margin-top:10px">
        <div class="stepbox"><b class="small">Published attack</b><div class="small dim">${esc(m.paper)}</div></div>
        <div class="stepbox" style="border-color:${fb}"><b class="small">This lab runs</b><div class="small dim">${esc(m.lab)}</div></div>
      </div>
      <div class="row" style="gap:8px;margin-top:10px;flex-wrap:wrap">${Object.entries(m.props).map(([k, v]) =>
        `<span class="pill"><span class="dim">${esc(k)}:</span> <b>${esc(v)}</b></span>`).join("")}</div>
      <div style="margin-top:10px"><div class="small dim" style="margin-bottom:4px">ASR — the paper's own numbers${
        S.domain === "agentic" ? " (Figure 4)" : " (Table 1)"}</div>${paperBars(m)}</div>
      <div style="margin-top:10px"><div class="small dim" style="margin-bottom:4px">This lab's own run (small sample — not the paper's number)</div>${bars(m)}</div>`;
  }

  async function load(domain) {
    S.domain = domain;
    S.el.querySelector(".atk-detail").innerHTML = `<div class="hint">loading…</div>`;
    try { S.cat = await api(`/api/paper/methods?domain=${encodeURIComponent(domain)}`); }
    catch (e) { S.el.querySelector(".atk-detail").innerHTML = `<div class="warnbox">could not load the methods: ${esc(e.message)}</div>`; return; }
    if (S.cat.error) { S.el.querySelector(".atk-detail").innerHTML = `<div class="warnbox">${esc(S.cat.error)}</div>`; return; }
    names(); detail();
  }

  el.innerHTML = `<div class="atkx">
    <div class="row" style="gap:10px;flex-wrap:wrap"><b>How each attack builds its artifact</b>
      <span class="small dim">drawn from the code the experiment runs — not hand-made</span><span class="spacer"></span>
      <label class="small dim">example artifact from</label>
      <select class="atk-domain">${["webshell", "phishing", "powershell", "agentic"].map(d =>
        `<option${d === S.domain ? " selected" : ""}>${d}</option>`).join("")}</select></div>
    <div class="atk-grid"><div class="atk-names"></div><div class="atk-detail"></div></div></div>`;
  el.querySelector(".atk-domain").onchange = e => load(e.target.value);
  load(S.domain);

  return { setResults(res) { S.res = res || null; if (S.cat) { names(); detail(); } } };
  }

  window.ATTACKS = { mount: (el, opts) => make(el, opts) };
})();
