"use strict";
/* /batch — one place that says, for every experiment, what its batch run is, whether a saved lab
 * result exists, and where to launch it. Launching happens on each experiment's own "Chạy batch" tab
 * (the form needs that experiment's parameters), the defense matrix on Schedule. */
(function () {
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => [...(r || document).querySelectorAll(s)];
  const esc = s => (s ?? "").toString().replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const B = x => window.LANG.both(x);
  const api = async u => (await fetch(u)).json();

  // tabs
  const show = t => { $$("#bTabs .tab").forEach(b => b.classList.toggle("on", b.dataset.tab === t)); $$(".tabpane").forEach(p => p.classList.toggle("on", p.id === "tab-" + t)); };
  $$("#bTabs .tab").forEach(b => b.onclick = () => { show(b.dataset.tab); history.replaceState(null, "", "#" + b.dataset.tab); });
  if (["exp", "def", "queue"].includes(location.hash.slice(1))) show(location.hash.slice(1));

  async function boot() {
    const [list, guide, presets, runs, health] = await Promise.all([api("/api/paper"), api("/api/guide"), api("/api/presets"), api("/api/runs"), api("/api/health").catch(() => ({}))]);
    $("#bKey").innerHTML = health.api_key_present
      ? `<span class="pill ok">${B({ vi: "API key trên server: có — LIVE chạy được", en: "Server API key: present — LIVE works" })}</span>`
      : `<span class="pill need">${B({ vi: "Chưa có API key — dán ở trang Models trước khi chạy", en: "No API key — paste one on the Models page before running" })}</span> <a href="/models">Models ↗</a>`;

    // 1 · paper experiments
    const exps = list.experiments.filter(e => e.id !== "4");
    const stats = {};
    await Promise.all(exps.filter(e => e.has_stats).map(async e => { try { stats[e.id] = await api(`/api/paper/${encodeURIComponent(e.id)}/stats`); } catch (x) { /* none */ } }));
    const how = e => e.kind === "live" || e.kind === "derived" ? { vi: "Chạy ở trang thí nghiệm →", en: "Run on its page →" }
      : e.kind === "benchmark" ? { vi: "Mở Schedule →", en: "Open Schedule →" }
      : e.kind === "offline" ? { vi: "Chỉ dòng lệnh — xem →", en: "CLI only — see →" } : { vi: "Không chạy được — xem số →", en: "Not runnable — see numbers →" };
    $("#bExp tbody").innerHTML = exps.map(e => {
      const g = guide.experiments[e.id] || {}, n = guide.names[e.id] || {};
      const st = stats[e.id], ts = st && st.available && ((st.meta && st.meta.ts) || st.ts);
      const target = e.kind === "benchmark" && e.page ? e.page : `/experiments/${e.id}#${e.kind === "reference" ? "result" : "batch"}`;
      const can = ["live", "derived", "benchmark"].includes(e.kind);
      return `<tr><td><span class="secbadge">${esc(e.section)}</span></td>
        <td><b>${B(n.short || e.short)}</b><div class="small dim">${esc(e.paper)}</div></td>
        <td class="small" style="max-width:420px">${B(g.batch || { vi: "", en: "" })}</td>
        <td>${ts ? `<span class="pill ok">${esc(ts)}</span>` : `<span class="pill none">${B({ vi: "chưa có", en: "none yet" })}</span>`}</td>
        <td style="white-space:nowrap"><a class="apibtn" ${can ? `style="background:var(--accent);color:#fff;border-color:transparent"` : ""} href="${esc(target)}">${B(how(e))}</a></td></tr>`;
    }).join("");

    // 2 · defense presets
    $("#bPresets").innerHTML = Object.entries(presets.presets || {}).map(([k, p]) => `<div class="xcard">
        <h3>${esc(p.label || k)}</h3>
        <div class="tg small">${(p.models || []).length} model · ${esc(p.scope || "all")} · ${esc(p.strategies || "core")}</div>
        <div class="acts"><a class="go" href="/schedule?preset=${encodeURIComponent(k)}">${B({ vi: "Mở với cấu hình này", en: "Open with this preset" })} ↗</a></div></div>`).join("");

    // 3 · queue
    const rr = (runs.runs || []).slice(0, 15);
    const stCls = s => s === "done" ? "ok" : s === "failed" || s === "error" ? "need" : "";
    $("#bQueue tbody").innerHTML = rr.length ? rr.map(r => {
      const p = r.progress || {}, pct = p.total ? Math.round(100 * (p.done || 0) / p.total) : 0;
      return `<tr><td><b>${esc(r.label || r.name)}</b><div class="small dim mono">${esc(r.id)}</div></td>
        <td><span class="pill ${stCls(r.state)}">${esc(r.state)}</span></td>
        <td style="min-width:150px"><div class="progress"><i style="width:${pct}%"></i></div><div class="small dim">${p.done || 0}/${p.total || 0}</div></td>
        <td class="small dim">${esc(r.created_at)}</td></tr>`;
    }).join("") : `<tr><td colspan="4" class="hint">${B({ vi: "Chưa có lần chạy nào.", en: "No runs yet." })}</td></tr>`;
  }
  boot().catch(e => { $("#bExp tbody").innerHTML = `<tr><td colspan="5" class="warnbox">${esc(e.message || e)}</td></tr>`; });
})();
