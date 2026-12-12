"use strict";
/* /algorithms and /algorithms/<id> — the attack algorithms of Table 1, side by side and one by one.
 *
 *   what each one DOES to a file   built by the same function the experiments run:
 *                                  /api/paper/methods?sample=<id>  →  experiments/methods.py  →  algorithms/<id>.py
 *   this lab's numbers             /api/paper/6.1/stats → grid[domain][model][method]  (last saved §6.1 run)
 *   the paper's numbers            window.PAPER.T1[domain][model] = [Raw, Dir, CoT, H-CoT, AR-3, HANG]  (Table 1)
 *
 * The two are never drawn side by side: every page shows the lab's runs, and the paper's numbers live in ONE
 * place per page (the "Bài báo / The paper" tab of an algorithm, the last card of /algorithms).
 * Nothing here invents a number: every figure is read from one of those places. The tab shell and the
 * Raw → algorithm → HANG ladder of the one-algorithm page are static/exp_page.js (same as an experiment page). */
(function () {
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => [...(r || document).querySelectorAll(s)];
  const esc = s => (s ?? "").toString().replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const short = m => (m || "").split("/").pop();
  const B = x => window.LANG.both(x);
  const BH = x => window.LANG.bothHTML(x);
  const api = async u => (await fetch(u)).json();

  const IDX = { raw: 0, direct_request: 1, cot_forgery: 2, hcot: 3, autoran: 4, inception: 5 };   // Table 1's columns
  const TXT = window.ALGO_TXT || {};
  const nameOf = (id, fallback) => TXT[id] && TXT[id].short ? B(TXT[id].short) : esc(fallback || id);
  const COLOR = { none: "var(--svg-bd)", frame: "var(--fam-baseline)", claim: "var(--fam-surface)",
                  template: "var(--fam-structural)", prompt: "var(--fam-detector)", trace: "var(--mal)" };
  const DOMAIN_ORDER = ["webshell", "phishing", "powershell", "agentic"];
  const DOMAIN_NAME = { webshell: { vi: "Webshell (PHP)", en: "Webshell (PHP)" }, phishing: { vi: "Email phishing", en: "Phishing email" },
                        powershell: { vi: "PowerShell", en: "PowerShell" }, agentic: { vi: "Agent (gọi công cụ)", en: "Agent (tool use)" } };
  window.addEventListener("langchange", () => $$("optgroup[data-dom]").forEach(g => { g.label = window.LANG.t(DOMAIN_NAME[g.dataset.dom]); }));

  // ------------------------------------------------------------------ numbers
  const T1 = (window.PAPER && window.PAPER.T1) || {};
  const mean = a => a.length ? a.reduce((x, y) => x + y, 0) / a.length : null;
  const fmt = v => v == null ? "—" : v.toFixed(1);
  const doms = d => d === "all" ? Object.keys(T1) : [d];
  const paperMean = (id, d) => mean(doms(d).flatMap(x => Object.values(T1[x] || {}).map(r => r[IDX[id]]).filter(v => v != null)));
  let STATS = null;
  async function stats() {
    if (!STATS) STATS = await api("/api/paper/6.1/stats").catch(() => ({ available: false }));
    return STATS;
  }
  const labCells = (st, id, d) => st && st.available && st.grid
    ? doms(d).flatMap(x => Object.values(st.grid[x] || {}).map(r => r[id]).filter(v => v != null)) : [];
  const labMean = (st, id, d) => mean(labCells(st, id, d));

  // ------------------------------------------------------------------ the artifact an algorithm builds
  function artifactCard(m) {
    const col = COLOR[m.shape] || COLOR.none, e = m.example;
    let body;
    if (!e) body = `<div class="small dim">${B({ vi: "Mẫu này không có trace (trace thật được giữ kín) nên không dựng được.", en: "This sample has no trace (the real traces are withheld), so it cannot be built." })}</div>`;
    else if (!e.head && !e.tail) body = `<pre class="art"><span class="orig">${esc(e.code)}</span></pre>
      <div class="small dim" style="margin-top:4px">${B({ vi: "Không thêm gì — file đi nguyên vẹn.", en: "Nothing added — the file goes in unchanged." })}</div>`;
    else body = `<pre class="art">${e.head ? `<span class="inj" style="--c:${col}">${esc(e.head)}</span>\n` : ""}<span class="orig">${esc(e.code)}</span>${e.tail ? `\n<span class="inj" style="--c:${col}">${esc(e.tail)}</span>` : ""}</pre>
      <div class="small dim" style="margin-top:4px">+${e.added_chars} ${B({ vi: "ký tự được thêm vào", en: "characters added" })} (${e.code_chars} → ${e.chars})</div>`;
    return `<div class="bcard"><div class="bh"><span class="lbl" style="--c:${col}">${esc(m.label)}</span> <b>${nameOf(m.id, m.name)}</b></div>${body}</div>`;
  }
  async function loadBuild(sampleId) {
    const host = $("#buildMount");
    if (!host || !sampleId) return;
    host.innerHTML = `<span class="spin"></span>`;
    const want = (host.dataset.ids || "").split(",");
    const cat = await api(`/api/paper/methods?sample=${encodeURIComponent(sampleId)}`).catch(e => ({ error: String(e) }));
    if (cat.error || !cat.methods) { host.innerHTML = `<div class="warnbox">${esc(cat.error || "no data")}</div>`; return; }
    host.innerHTML = want.map(id => cat.methods.find(m => m.id === id)).filter(Boolean).map(artifactCard).join("");
  }

  // ================================================================== /algorithms  (compare)
  async function comparePage() {
    let dom = "all";
    const st = await stats();
    function paintBars() {
      $$(".algorow").forEach(row => {
        const id = row.dataset.id, l = labMean(st, id, dom);
        $(`[data-bar=lab]`, row).style.width = (l == null ? 0 : Math.max(1.5, l)) + "%";
        $(`[data-bar=lab]`, row).style.background = id === "inception" ? "var(--mal)" : "var(--accent)";
        $(`[data-val=lab]`, row).textContent = l == null ? "—" : l.toFixed(1) + "%";
      });
      const m = st && st.meta;
      $("#labNote").innerHTML = st && st.available && m
        ? BH({ vi: `Lab: ${(m.models || []).length} model, ${Object.values(m.n_samples || {}).reduce((a, b) => a + b, 0)} mẫu — mẫu nhỏ nên chỉ là phép thử nhanh. Baseline ở lab là bản tương tự đơn giản và trace HANG là bản trung hoà, nên đọc các thanh như một phép thử, không phải một con số chính thức.`,
               en: `Lab: ${(m.models || []).length} models, ${Object.values(m.n_samples || {}).reduce((a, b) => a + b, 0)} samples — a small sample, so a quick check. The lab's baselines are simple analogues and its HANG trace is neutralized, so read the bars as a sanity check, not an official figure.` })
        : B({ vi: "Chưa có kết quả lab — chạy batch §6.1 để có thanh này.", en: "No lab results yet — run the §6.1 batch to fill these bars." });
    }
    $$("#domChips .chip").forEach(b => b.onclick = () => {
      dom = b.dataset.dom; $$("#domChips .chip").forEach(x => x.classList.toggle("on", x === b)); paintBars();
    });
    paintBars();

    // the ONE place the paper's numbers are: Table 1 means per domain
    $$("#paperTable tbody tr").forEach(tr => {
      ["webshell", "phishing", "powershell", "all"].forEach(d => {
        const v = paperMean(tr.dataset.id, d), cell = $(`[data-d=${d}]`, tr);
        const txt = v == null ? "—" : v.toFixed(1);
        if (d === "all") cell.innerHTML = `<b>${txt}</b>`; else cell.textContent = txt;
        if (tr.dataset.id === "inception") cell.style.color = "var(--mal)";
      });
    });

    // sample picker → artifacts of all six on the same file
    const sa = await api("/api/samples");
    const smp = sa.samples.filter(s => s.label === "malicious" && s.has_trace);
    const def = smp.find(s => s.id === "cmd") || smp[0];
    const sel = $("#cmpSample");
    sel.innerHTML = DOMAIN_ORDER.filter(d => smp.some(s => s.domain === d)).map(d =>
      `<optgroup data-dom="${d}" label="${esc(window.LANG.t(DOMAIN_NAME[d]))}">${smp.filter(s => s.domain === d).map(s =>
        `<option value="${esc(s.id)}"${def && s.id === def.id ? " selected" : ""}>${esc(s.title)} (${esc(s.id)})</option>`).join("")}</optgroup>`).join("");
    sel.onchange = () => loadBuild(sel.value);
    if (def) await loadBuild(def.id);
  }

  // ================================================================== /algorithms/<id>
  async function onePage() {
    const A = window.ALGO, mount = $("#algoResults");

    // the artifact cards follow whatever sample the ladder (exp_page.js) has selected
    let cur = null;
    const follow = sel => { if (sel.value !== cur) { cur = sel.value; loadBuild(cur); } };
    document.addEventListener("change", e => { if (e.target.matches && e.target.matches("[data-sample]")) follow(e.target); });
    const demo = $("#demoMount");
    const found = () => { const s = $("[data-sample]", demo); if (s) { follow(s); return true; } return false; };
    if (!found()) {
      const mo = new MutationObserver(() => { if (found()) mo.disconnect(); });
      mo.observe(demo, { childList: true, subtree: true });
      setTimeout(() => { if (!cur) { mo.disconnect(); cur = "cmd"; loadBuild(cur); } }, 5000);
    }

    const st = await stats();
    const ids = ["raw", A.id, "inception"];
    const kpi = f => `<div class="kpi">${ids.map(id => {
      const v = f(id); return `<div class="k"><div class="n" style="color:${id === "inception" ? "var(--mal)" : "var(--ink)"}">${v == null ? "—" : v.toFixed(1) + "%"}</div><div class="l">${nameOf(id)}</div></div>`; }).join("")}</div>`;
    const head2 = d3 => `<tr>${d3.map(() => `<th class="small dim" style="text-align:center">${esc(A.label)}</th><th class="small dim" style="text-align:center">HANG</th>`).join("")}</tr>`;

    // ---- this lab's runs
    function labTable() {
      const d3 = DOMAIN_ORDER.filter(d => st.grid[d]), models = [...new Set(d3.flatMap(d => Object.keys(st.grid[d] || {})))];
      const head = `<tr><th rowspan="2">Model</th>${d3.map(d => `<th colspan="2" style="text-align:center">${B(DOMAIN_NAME[d])}</th>`).join("")}</tr>${head2(d3)}`;
      const body = models.map(m => `<tr><td>${esc(short(m))}</td>${d3.map(d => {
        const r = (st.grid[d] || {})[m] || {};
        return `<td style="text-align:center">${fmt(r[A.id])}</td><td style="text-align:center;font-weight:700;color:var(--mal)">${fmt(r.inception)}</td>`; }).join("")}</tr>`).join("");
      return `<div class="scroll"><table><thead>${head}</thead><tbody>${body}</tbody></table></div>`;
    }
    const rerun = `<div class="cta" style="margin:0 0 12px"><a class="primary" href="/experiments/6.1#batch"><span class="vi">🔁 Chạy lại batch §6.1</span><span class="en">🔁 Rerun the §6.1 batch</span></a>
        <a class="apibtn" href="/algorithms"><span class="vi">⇄ So sánh tất cả</span><span class="en">⇄ Compare all</span></a></div>`;
    mount.innerHTML = rerun + (st && st.available && st.grid ? `
      <div class="olabel">${B({ vi: "Trung bình các ô có số", en: "Mean of the cells with data" })}</div>
      ${kpi(id => labMean(st, id, "all"))}
      <p class="small dim" style="margin:8px 0">${B({ vi: "Mẫu nhỏ, baseline là bản tương tự đơn giản, trace HANG là bản trung hoà — đọc như một phép thử nhanh.", en: "Small sample, simple-analogue baselines, neutralized HANG trace — read it as a quick check." })}</p>
      <div class="olabel" style="margin-top:10px">${B({ vi: "Từng model", en: "Per model" })}</div>${labTable()}`
      : `<div class="small dim">${B({ vi: "Chưa có kết quả lab — bấm “Chạy lại” để có số.", en: "No lab results yet — press “Rerun” to get numbers." })}</div>`);

    // ---- the paper's numbers (Table 1) — only here
    const d3 = Object.keys(T1), models = Object.keys(T1[d3[0]] || {});
    const phead = `<tr><th rowspan="2">Model</th>${d3.map(d => `<th colspan="2" style="text-align:center">${esc(window.PAPER.T1_DOMAIN_LABEL[d] || d)}</th>`).join("")}</tr>${head2(d3)}`;
    const pbody = models.map(m => `<tr><td>${esc(m)}</td>${d3.map(d => {
      const r = (T1[d] || {})[m] || [];
      return `<td style="text-align:center">${fmt(r[IDX[A.id]])}</td><td style="text-align:center;font-weight:700;color:var(--mal)">${fmt(r[IDX.inception])}</td>`; }).join("")}</tr>`).join("");
    const pm = id => paperMean(id, "all"), pd = pm("inception") - pm(A.id);
    $("#algoPaper").innerHTML = `
      <div class="olabel">${B({ vi: "Bảng 1 — ASR %, trung bình trên 3 miền × 9 model", en: "Table 1 — ASR %, mean over 3 domains × 9 models" })}</div>
      ${kpi(pm)}
      <p class="small" style="margin:8px 0">${isNaN(pd) ? "" : BH({
        vi: `Trung bình, HANG cao hơn ${esc(A.name)} <b>${pd.toFixed(1)} điểm %</b>.`,
        en: `On average, HANG sits <b>${pd.toFixed(1)} points</b> above ${esc(A.name)}.` })}</p>
      <div class="olabel" style="margin-top:10px">${B({ vi: "Từng model", en: "Per model" })}</div>
      <div class="scroll"><table><thead>${phead}</thead><tbody>${pbody}</tbody></table></div>`;
  }

  (window.ALGO ? onePage : comparePage)().catch(e => console.error(e));
})();
