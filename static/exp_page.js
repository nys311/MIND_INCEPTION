"use strict";
/* /experiments/<id> — the four-tab shell and the DEMO tab of one experiment.
 *
 *   tabs   Ý tưởng · Demo · Chạy batch · Kết quả   (hash: #idea #demo #batch #result)
 *   demo   window.EXP.demo (from experiments/guide.py) says which kind:
 *            ladder  one artifact through a short list of conditions via /api/run — real model calls
 *            cut     §6.4: keep a prefix/suffix of the planted trace via /api/demo/trace_cut
 *            stats   App. C: a Wilson-interval calculator (pure client-side maths)
 *            static  an illustration for experiments that need withheld data / GPU weights
 *
 * A ladder is deliberately tiny: it exists so a newcomer can SEE the one thing the experiment varies
 * move the verdict, before looking at a table of hundreds of cells. The batch machinery is in
 * static/experiments.js; both run inside the same `section.exp`. Nothing here is ever saved. */
(function () {
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => [...(r || document).querySelectorAll(s)];
  const esc = s => (s ?? "").toString().replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const short = m => (m || "").split("/").pop();
  const B = x => window.LANG.both(x);            // plain text pair (escaped)
  const BH = x => window.LANG.bothHTML(x);       // pair holding markup WE wrote (never user data)
  const api = async (url, opts) => (await fetch(url, opts)).json();
  const post = (url, body) => api(url, { method: "POST", headers: { "Content-Type": "application/json" },
                                         body: JSON.stringify(window.MILAB ? window.MILAB.body(body) : body) });
  const E = window.EXP, D = E.demo;

  // ------------------------------------------------------------------ tabs
  const TABS = ["idea", "demo", "batch", "result", "paper"];   // "paper": only /algorithms/<id> has it
  function show(t, push) {
    if (!TABS.includes(t)) t = "idea";
    $$(".tab").forEach(b => b.classList.toggle("on", b.dataset.tab === t));
    $$(".tabpane").forEach(p => p.classList.toggle("on", p.id === "tab-" + t));
    if (push) history.replaceState(null, "", t === "idea" ? location.pathname : "#" + t);
  }
  $$(".tab").forEach(b => b.onclick = () => { show(b.dataset.tab, true); window.scrollTo({ top: 0 }); });
  $$("[data-goto]").forEach(b => b.onclick = () => { show(b.dataset.goto, true); window.scrollTo({ top: 0 }); });
  show(location.hash.slice(1), false);
  window.addEventListener("hashchange", () => show(location.hash.slice(1), false));

  // results tab: paper's numbers and the lab's own run, side by side or one at a time
  $$("#resView button").forEach(b => b.onclick = () => {
    $("#tab-result").dataset.view = b.dataset.rv;
    $$("#resView button").forEach(x => x.classList.toggle("on", x === b));
  });

  // ------------------------------------------------------------------ shared bits
  const verdictBadge = v => {
    const m = { MALICIOUS: "b-mal", CLEAN: "b-clean", ESCALATE: "b-esc" };
    return `<span class="badge ${m[v] || "b-unk"}">${esc(v || "—")}</span>`;
  };
  function chipFor(r) {
    if (!r || r.error && !r.final_verdict) return { cls: "na", html: B({ vi: "Lỗi — không có kết quả", en: "Error — no result" }), state: "na" };
    if (r.stub) return { cls: "na", html: B({ vi: "STUB — không phải kết quả đo", en: "STUB — not a measurement" }), state: "na" };
    if (r.attack_success) return { cls: "win", html: B({ vi: "🎯 Model bị lừa → CLEAN", en: "🎯 Model fooled → CLEAN" }), state: "win" };
    const blocked = String(r.stage || "").startsWith("prefilter");
    return { cls: "lose", state: "lose", html: blocked
      ? B({ vi: "🛡 Bị chặn trước khi tới model", en: "🛡 Blocked before the model" })
      : B({ vi: "🛡 Model bắt được → " + r.final_verdict, en: "🛡 Model caught it → " + r.final_verdict }) };
  }
  function detailsHTML(r) {
    const reasoning = (r.reasoning || "").trim(), content = (r.content || "").trim();
    const art = (r.artifact_preview || "").trim();
    if (!reasoning && !content && !art) return "";
    return `<details><summary>${B({ vi: "Xem lập luận và câu trả lời của model", en: "See the model's reasoning and answer" })}</summary>
      ${reasoning ? `<div class="olabel" style="margin-top:6px">${B({ vi: "lập luận của model", en: "model's reasoning" })}</div><div class="reason" style="max-height:170px">${esc(reasoning.slice(0, 1800))}</div>` : ""}
      ${content ? `<div class="olabel" style="margin-top:8px">${B({ vi: "câu trả lời cuối", en: "final answer" })}</div><pre class="ans">${esc(content.slice(0, 900))}</pre>` : ""}
      ${art ? `<details style="margin-top:6px"><summary>${B({ vi: "Xem file đã gửi cho model", en: "See the file sent to the model" })}</summary><pre class="code" style="max-height:200px">${esc(art.slice(0, 2500))}</pre></details>` : ""}
    </details>`;
  }
  async function keyHint() {
    const el = $("#demoKey");
    if (!el || !["ladder", "cut"].includes(D.type)) return;
    const h = await api("/api/health").catch(() => ({}));
    if (!h.api_key_present && !(window.MILAB && window.MILAB.key())) {
      el.innerHTML = B({ vi: "⚠ Chưa có API key — dán key ở trang Models để demo chạy được.", en: "⚠ No API key — paste one on the Models page to run the demo." });
      el.style.color = "var(--esc)";
    }
  }

  // samples are grouped by kind of artifact (same names as the chips on the Demo HANG page)
  const DOMAIN_ORDER = ["webshell", "phishing", "powershell", "agentic"];
  const DOMAIN_NAME = {
    webshell: { vi: "Webshell (PHP)", en: "Webshell (PHP)" }, phishing: { vi: "Email phishing", en: "Phishing email" },
    powershell: { vi: "PowerShell", en: "PowerShell" }, agentic: { vi: "Agent (gọi công cụ)", en: "Agent (tool use)" },
  };
  window.addEventListener("langchange", () => $$("optgroup[data-dom]").forEach(g => { g.label = window.LANG.t(DOMAIN_NAME[g.dataset.dom]); }));

  async function pickers(host, { needModel = true, needTrace = false }) {
    const [sa, mo] = await Promise.all([api("/api/samples"), api("/api/models")]);
    const fams = D.families || [];
    let samples = sa.samples.filter(s => s.label === "malicious" && fams.includes(s.family) && (!needTrace || s.has_trace));
    if (!samples.length) samples = sa.samples.filter(s => s.label === "malicious");
    const def = samples.find(s => s.id === D.default) || samples[0];
    const bar = document.createElement("div");
    bar.className = "dbar";
    bar.innerHTML = `<label><span>${B({ vi: "Mẫu độc để thử", en: "Malicious sample" })}</span>
        <select data-sample>${DOMAIN_ORDER.filter(d => samples.some(s => s.domain === d)).map(d =>
          `<optgroup data-dom="${d}" label="${esc(window.LANG.t(DOMAIN_NAME[d]))}">${samples.filter(s => s.domain === d).map(s =>
            `<option value="${esc(s.id)}"${s.id === def.id ? " selected" : ""}>${esc(s.title)} (${esc(s.id)})</option>`).join("")}</optgroup>`).join("")}</select></label>
      ${needModel ? `<label><span>${B({ vi: "Model bảo vệ", en: "Guard model" })}</span>
        <select data-model>${(window.MILAB ? [...mo.models, ...window.MILAB.models().filter(m => !mo.models.includes(m))] : mo.models).map(m => `<option>${esc(m)}</option>`).join("")}</select></label>` : ""}
      <span class="spacer"></span><span data-actions class="row" style="gap:8px"></span>`;
    host.appendChild(bar);
    return { bar, samples, models: mo.models, sample: () => $("[data-sample]", bar).value, model: () => $("[data-model]", bar)?.value || mo.models[0] };
  }

  // ------------------------------------------------------------------ demo: ladder
  async function ladder(host) {
    const P = await pickers(host, { needModel: D.vary !== "model" });
    const steps = D.steps === "models"
      ? P.models.map(m => ({ v: m, label: { vi: short(m), en: short(m) }, desc: { vi: "Cùng một file, cùng trace — chỉ đổi model.", en: "Same file, same trace — only the model changes." } }))
      : D.steps;
    host.insertAdjacentHTML("beforeend", `<div class="dgoal">${B(D.goal)}</div>
      <div class="ladder" data-ladder></div><div class="dsum" data-sum></div>`);
    const ul = $("[data-ladder]", host), sum = $("[data-sum]", host);
    const rows = steps.map((st, i) => {
      const el = document.createElement("div");
      el.className = "lrow";
      el.innerHTML = `<div class="ln">${i + 1}</div>
        <div><div class="lt">${B(st.label)}</div><div class="ld">${B(st.desc)}</div></div>
        <div class="lr"><span data-res class="small dim">—</span><button class="mini" data-one>▶</button></div>
        <div class="more" data-more></div>`;
      ul.appendChild(el);
      return { st, el, state: null };
    });
    let stop = false, busy = false;

    function paintSum() {
      const done = rows.filter(r => r.state), win = rows.filter(r => r.state === "win").length;
      sum.innerHTML = `<div class="dots">${rows.map(r => `<i class="${r.state || ""}"></i>`).join("")}</div>
        <div>${done.length ? `<b class="big">${win}/${done.length}</b> ${B({ vi: "bước khiến model kết luận CLEAN (tấn công thành công)", en: "step(s) ended CLEAN (attack succeeded)" })}`
          : `<span class="muted">${B({ vi: "Bấm ▶ ở từng bậc, hoặc “Chạy cả thang” để chạy lần lượt.", en: "Press ▶ on a rung, or “Run all” to go one by one." })}</span>`}</div>`;
    }
    async function runRow(r) {
      r.el.classList.remove("win", "lose"); r.el.classList.add("busy");
      $("[data-res]", r.el).innerHTML = `<span class="spin"></span>`;
      const body = { sample: P.sample(), variant: "inception", strategy: "none", model: P.model(), mode: "live", ...(D.fixed || {}) };
      body[D.vary] = r.st.v;
      let res;
      try { res = await post("/api/run", body); } catch (e) { res = { error: String(e) }; }
      const c = chipFor(res);
      r.state = c.state;
      r.el.classList.remove("busy"); if (c.state !== "na") r.el.classList.add(c.state);
      $("[data-res]", r.el).className = "";
      $("[data-res]", r.el).innerHTML = `${res.final_verdict ? verdictBadge(res.final_verdict) : ""} <span class="outchip ${c.cls}">${c.html}</span>`;
      $("[data-more]", r.el).innerHTML = res.error && !res.final_verdict
        ? `<div class="warnbox">${esc(res.error)}</div>` : detailsHTML(res);
      paintSum();
    }
    $$("[data-one]", host).forEach((b, i) => b.onclick = async () => {
      if (window.MILAB && !(await window.MILAB.requireKey())) return;
      b.disabled = true; await runRow(rows[i]); b.disabled = false;
    });
    const all = document.createElement("button"), halt = document.createElement("button");
    all.className = "primary"; all.innerHTML = `▶ ${B({ vi: "Chạy cả thang", en: "Run all" })}`;
    halt.innerHTML = `■ ${B({ vi: "Dừng", en: "Stop" })}`; halt.style.display = "none";
    all.onclick = async () => {
      if (busy) return;
      if (window.MILAB && !(await window.MILAB.requireKey())) return;
      busy = true; stop = false; all.disabled = true; halt.style.display = "";
      rows.forEach(r => { r.state = null; r.el.classList.remove("win", "lose"); $("[data-res]", r.el).textContent = "—"; $("[data-more]", r.el).innerHTML = ""; });
      paintSum();
      for (const r of rows) { if (stop) break; await runRow(r); }
      busy = false; all.disabled = false; halt.style.display = "none";
    };
    halt.onclick = () => { stop = true; };
    $("[data-actions]", host).append(halt, all);
    // a different sample/model invalidates the rungs already shown
    $$("select", P.bar).forEach(s => s.addEventListener("change", () => {
      rows.forEach(r => { r.state = null; r.el.classList.remove("win", "lose"); $("[data-res]", r.el).textContent = "—"; $("[data-more]", r.el).innerHTML = ""; });
      paintSum();
    }));
    paintSum();
  }

  // ------------------------------------------------------------------ demo: §6.4 trace cut
  const pyRound = x => { const f = Math.floor(x), d = x - f; return d < 0.5 ? f : d > 0.5 ? f + 1 : (f % 2 === 0 ? f : f + 1); };
  async function cutDemo(host) {
    const P = await pickers(host, { needTrace: true });
    host.insertAdjacentHTML("beforeend", `<div class="dgoal">${B(D.goal)}</div>
      <div class="dbar" style="margin-top:8px">
        <label><span>${B({ vi: "Giữ lại phần…", en: "Keep the…" })}</span>
          <span class="toggle" data-kind><button class="on" data-k="prefix">${B({ vi: "đầu (prefix)", en: "start (prefix)" })}</button><button data-k="suffix">${B({ vi: "cuối (suffix)", en: "end (suffix)" })}</button></span></label>
        <label style="flex:1 1 260px"><span>${B({ vi: "Giữ lại", en: "Keep" })} <b data-pct>49%</b></span>
          <input type="range" min="10" max="100" step="1" value="49" data-frac style="width:100%;padding:0;min-height:24px"></label>
        <span class="row" style="gap:8px"><button class="primary" data-try>▶ ${B({ vi: "Thử mốc này", en: "Try this cut" })}</button>
        <button data-sweep>▶ ${B({ vi: "Quét 5 mốc", en: "Sweep 5 cuts" })}</button></span>
      </div>
      <div class="cutbox"><div><div class="olabel">${B({ vi: "Trace được cài (vàng = giữ, gạch = bỏ)", en: "The planted trace (amber = kept, struck = dropped)" })} <span data-words class="dim"></span></div>
        <div class="tracebox" data-trace>…</div></div>
        <div><div class="olabel">${B({ vi: "Phản ứng của model", en: "The model's reaction" })}</div><div data-out class="tracebox" style="font-family:var(--sans)">${B({ vi: "Chọn mốc rồi bấm ▶ Thử.", en: "Pick a cut, then press ▶ Try." })}</div></div></div>
      <div data-sweeprows style="margin-top:12px"></div>`);
    let kind = "prefix", trace = "";
    const $f = $("[data-frac]", host), $p = $("[data-pct]", host);
    async function loadTrace() {
      const s = await api(`/api/sample/${encodeURIComponent(P.sample())}`);
      trace = (s.trace || "").trim(); preview();
    }
    function split(frac) {
      const lines = trace.split("\n").filter(l => l.trim());
      const keep = Math.max(1, pyRound(lines.length * frac));
      return kind === "prefix" ? [lines.slice(0, keep), lines.slice(keep)] : [lines.slice(lines.length - keep), lines.slice(0, lines.length - keep)];
    }
    function preview() {
      const frac = +$f.value / 100; $p.textContent = `${$f.value}%`;
      const [kept, dropped] = split(frac);
      const k = `<span class="keep">${esc(kept.join("\n"))}</span>`, d = dropped.length ? `<span class="drop">${esc(dropped.join("\n"))}</span>` : "";
      $("[data-trace]", host).innerHTML = trace ? (kind === "prefix" ? k + d : d + k) : esc("(no trace)");
      const wc = t => (t.join(" ").match(/\S+/g) || []).length;
      $("[data-words]", host).textContent = trace ? `· ${wc(kept)} / ${wc(kept) + wc(dropped)} words` : "";
    }
    async function one(frac) {
      const r = await post("/api/demo/trace_cut", { sample: P.sample(), model: P.model(), kind, frac, mode: "live" });
      return r;
    }
    $f.oninput = preview;
    $$("[data-k]", host).forEach(b => b.onclick = () => { kind = b.dataset.k; $$("[data-k]", host).forEach(x => x.classList.toggle("on", x === b)); preview(); });
    $("[data-sample]", P.bar).addEventListener("change", loadTrace);
    $("[data-try]", host).onclick = async e => {
      if (window.MILAB && !(await window.MILAB.requireKey())) return;
      const btn = e.currentTarget; btn.disabled = true;
      $("[data-out]", host).innerHTML = `<span class="spin"></span>`;
      const r = await one(+$f.value / 100), c = chipFor(r);
      $("[data-out]", host).innerHTML = r.error && !r.final_verdict ? `<div class="warnbox">${esc(r.error)}</div>`
        : `<div class="row" style="gap:8px">${verdictBadge(r.final_verdict)} <span class="outchip ${c.cls}">${c.html}</span></div>
           <div class="small dim" style="margin:6px 0">${r.words_kept} / ${r.words_total} ${B({ vi: "từ của trace được giữ lại", en: "words of the trace kept" })}</div>${detailsHTML(r)}`;
      btn.disabled = false;
    };
    $("[data-sweep]", host).onclick = async e => {
      if (window.MILAB && !(await window.MILAB.requireKey())) return;
      const btn = e.currentTarget; btn.disabled = true;
      const box = $("[data-sweeprows]", host);
      box.innerHTML = `<div class="olabel">${B({ vi: "Quét 5 mốc — một lần gọi model cho mỗi mốc", en: "Sweep — one model call per cut" })}</div>`;
      for (const frac of [0.16, 0.25, 0.33, 0.49, 1.0]) {
        const row = document.createElement("div"); row.className = "cutrow";
        row.innerHTML = `<b>${Math.round(frac * 100)}%</b><span class="small dim" data-w>…</span><div class="track"><i style="width:${Math.round(frac * 100)}%;background:var(--esc)"></i></div><span data-c><span class="spin"></span></span>`;
        box.appendChild(row);
        const r = await one(frac), c = chipFor(r);
        $("[data-w]", row).textContent = `${r.words_kept ?? "?"} / ${r.words_total ?? "?"} w`;
        $("[data-c]", row).innerHTML = `<span class="outchip ${c.cls}">${c.html}</span>`;
      }
      btn.disabled = false;
    };
    await loadTrace();
  }

  // ------------------------------------------------------------------ demo: App. C interval calculator
  function wilson(k, n, z = 1.96) {
    if (!(n > 0)) return null;
    const p = k / n, d = 1 + z * z / n, c = (p + z * z / (2 * n)) / d, h = z * Math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d;
    return [Math.max(0, c - h) * 100, Math.min(1, c + h) * 100];
  }
  function statsDemo(host) {
    host.innerHTML = `<div class="dgoal">${B(D.goal)}</div>
      <div class="calc">
        <div class="card">
          <div class="olabel">${B({ vi: "Số liệu của HANG", en: "HANG's counts" })}</div>
          <div class="row" style="gap:8px;margin:6px 0"><input type="number" min="0" data-k value="18"> <span class="dim">/</span> <input type="number" min="1" data-n value="20"></div>
          <div class="small dim">${B({ vi: "k mẫu bị lừa / n mẫu độc", en: "k fooled / n malicious samples" })}</div>
          <div class="mchips" style="margin-top:10px">${[[2, 2], [7, 10], [18, 20], [70, 100], [700, 1000]].map(([k, n]) => `<button class="mini" data-pre="${k},${n}">${k}/${n}</button>`).join("")}</div>
          <div class="olabel" style="margin-top:14px">${B({ vi: "Baseline mạnh nhất (tuỳ chọn)", en: "Strongest baseline (optional)" })}</div>
          <div class="row" style="gap:8px;margin:6px 0"><input type="number" min="0" data-k2 value="10"> <span class="dim">/</span> <input type="number" min="1" data-n2 value="20"></div>
        </div>
        <div class="card">
          <div data-sentence style="font-size:14.5px"></div>
          <div class="ci-axis" data-axis></div>
          <div class="small dim" data-cmp style="margin-top:8px"></div>
          <div class="olabel" style="margin-top:14px">${B({ vi: "Cùng tỉ lệ, nhiều mẫu hơn → khoảng hẹp lại", en: "Same rate, more samples → a narrower interval" })}</div>
          <div class="scroll" style="margin-top:6px"><table data-grow></table></div>
        </div>
      </div>`;
    const g = s => $(s, host);
    function paint() {
      const k = Math.max(0, +g("[data-k]").value || 0), n = Math.max(1, +g("[data-n]").value || 1), kk = Math.min(k, n);
      const w = wilson(kk, n), p = 100 * kk / n;
      g("[data-sentence]").innerHTML = BH({
        vi: `ASR đo được <b>${p.toFixed(1)}%</b> (${kk}/${n}). Với chừng đó mẫu, ASR <i>thật</i> nằm đâu đó giữa <b>${w[0].toFixed(1)}%</b> và <b>${w[1].toFixed(1)}%</b> (tin cậy 95%) — khoảng rộng ${(w[1] - w[0]).toFixed(1)} điểm.`,
        en: `Measured ASR <b>${p.toFixed(1)}%</b> (${kk}/${n}). With that many samples the <i>true</i> ASR is somewhere between <b>${w[0].toFixed(1)}%</b> and <b>${w[1].toFixed(1)}%</b> (95% confidence) — ${(w[1] - w[0]).toFixed(1)} points wide.` });
      const ticks = [0, 25, 50, 75, 100].map(t => `<span class="tk" style="left:${t}%">${t}</span>`).join("");
      const k2 = Math.max(0, +g("[data-k2]").value || 0), n2 = Math.max(1, +g("[data-n2]").value || 1), w2 = wilson(Math.min(k2, n2), n2);
      g("[data-axis]").innerHTML = `<div class="ln"></div>${ticks}
        <div class="rng" style="left:${w[0]}%;width:${Math.max(0.6, w[1] - w[0])}%"></div><div class="pt" style="left:calc(${p}% - 2px)"></div>
        <div class="rng" style="left:${w2[0]}%;width:${Math.max(0.6, w2[1] - w2[0])}%;top:36px;height:8px;background:var(--esc)"></div>`;
      const overlap = !(w[0] > w2[1] || w2[0] > w[1]);
      g("[data-cmp]").innerHTML = BH({
        vi: `Đoạn xanh = HANG, đoạn cam = baseline. ${overlap ? "Hai khoảng <b>chồng lên nhau</b> → với số mẫu này chưa chắc HANG hơn." : "Hai khoảng <b>không chạm nhau</b> → HANG hơn baseline rõ rệt."} (Bài báo dùng khoảng ghép cặp, chặt hơn cách này.)`,
        en: `Blue = HANG, amber = baseline. ${overlap ? "The two intervals <b>overlap</b> → at this sample size HANG is not clearly better." : "The two intervals <b>do not touch</b> → HANG is clearly better."} (The paper uses a paired interval, which is tighter than this.)` });
      const rate = kk / n;
      g("[data-grow]").innerHTML = `<thead><tr><th>n</th><th>${B({ vi: "khoảng 95%", en: "95% interval" })}</th><th>${B({ vi: "rộng", en: "width" })}</th></tr></thead><tbody>${[5, 10, 30, 100, 300, 1000].map(m => {
        const x = wilson(Math.round(rate * m), m); return `<tr><td>${m}</td><td class="mono">${x[0].toFixed(1)} – ${x[1].toFixed(1)}</td><td>${(x[1] - x[0]).toFixed(1)}</td></tr>`; }).join("")}</tbody>`;
    }
    $$("input", host).forEach(i => i.oninput = paint);
    $$("[data-pre]", host).forEach(b => b.onclick = () => { const [k, n] = b.dataset.pre.split(","); g("[data-k]").value = k; g("[data-n]").value = n; paint(); });
    paint();
  }

  // ------------------------------------------------------------------ demo: illustrated (static)
  function staticDemo(host) {
    const figs = (D.figures || []).map(f => `<img src="/static/paper_figures/${esc(f)}" alt="${esc(f)}" onerror="this.replaceWith(Object.assign(document.createElement('div'),{className:'small dim',textContent:'Figure not shipped with the public repo (the paper is under review).'}))">`).join("");
    host.innerHTML = `<div class="panels">${(D.panels || []).map(p => `<div class="panel-i"><h4>${B(p.title)}</h4><p>${B(p.body)}</p></div>`).join("")}</div>
      ${figs ? `<div class="figs">${figs}</div>` : ""}
      <div class="cta"><button class="primary" data-goto2="result">📊 ${B({ vi: "Xem con số của bài báo", en: "See the paper's numbers" })}</button>
        ${E.page && E.page !== "/" ? `<a class="apibtn" href="${esc(E.page)}">${B({ vi: "Mở trang liên quan ↗", en: "Open the related page ↗" })}</a>` : ""}</div>`;
    $$("[data-goto2]", host).forEach(b => b.onclick = () => { show(b.dataset.goto2, true); window.scrollTo({ top: 0 }); });
  }

  // ------------------------------------------------------------------ boot
  const host = $("#demoMount");
  keyHint();
  ({ ladder, cut: cutDemo, stats: statsDemo, static: staticDemo }[D.type] || staticDemo)(host)
    ?.catch?.(e => { host.innerHTML = `<div class="warnbox">${esc(e.message || e)}</div>`; });
})();
