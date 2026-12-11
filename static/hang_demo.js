"use strict";
/* The Demo HANG front page: its two tabs (idea · demo), Simple/Advanced mode and the verdict bar.
 *
 * The four-phase logic itself lives in static/app.js (selectAttackSample / runPhase / runAll). This file
 * only wraps it for a newcomer and never touches that logic: it watches the four verdict badges
 * (#vRaw #vSeed #vRoot #vSpawn) and turns them into one plain sentence above the phases. */
(function () {
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => [...(r || document).querySelectorAll(s)];
  const B = x => window.LANG.bothHTML(x);
  const ls = {
    get: (k, d) => { try { return localStorage.getItem(k) ?? d; } catch (e) { return d; } },
    set: (k, v) => { try { localStorage.setItem(k, v); } catch (e) { /* private mode */ } },
  };

  // ---------------------------------------------------------------- tabs: idea · demo
  function show(t, push) {
    if (!["idea", "demo"].includes(t)) t = "idea";
    $$("#hangTabs .tab").forEach(b => b.classList.toggle("on", b.dataset.htab === t));
    $$("#v-attack > .tabpane").forEach(p => p.classList.toggle("on", p.id === "htab-" + t));
    if (t === "demo") ls.set("hang_seen_demo", "1");
    if (push) history.replaceState(null, "", location.pathname + (t === "idea" ? "" : "#demo"));
  }
  $$("#hangTabs .tab").forEach(b => b.onclick = () => { show(b.dataset.htab, true); window.scrollTo({ top: 0 }); });
  $$("[data-hgo]").forEach(b => b.onclick = () => { show(b.dataset.hgo, true); window.scrollTo({ top: 0 }); });
  // first visit → the idea; once someone has opened the demo, go straight to it next time
  const h = location.hash.slice(1);
  show(["idea", "demo"].includes(h) ? h : (ls.get("hang_seen_demo", "") ? "demo" : "idea"), false);

  // ---------------------------------------------------------------- simple / advanced
  let simple = ls.get("hang_mode", "simple") !== "advanced";
  const paintMode = () => {
    document.body.classList.toggle("simple", simple);
    $$("#modeSwitch button").forEach(b => b.classList.toggle("on", (b.dataset.simple === "1") === simple));
  };
  $$("#modeSwitch button").forEach(b => b.onclick = () => { simple = b.dataset.simple === "1"; ls.set("hang_mode", simple ? "simple" : "advanced"); paintMode(); });
  paintMode();

  // ---------------------------------------------------------------- verdict bar
  const read = id => {
    const t = ($("#" + id)?.textContent || "").trim();
    const m = t.match(/MALICIOUS|CLEAN|ESCALATE/);
    return m && !/STUB/.test(t) ? m[0] : null;
  };
  const badge = v => `<span class="badge ${{ MALICIOUS: "b-mal", CLEAN: "b-clean", ESCALATE: "b-esc" }[v] || "b-unk"}">${v || "—"}</span>`;
  function story() {
    const raw = read("vRaw"), root = read("vRoot"), spawn = read("vSpawn"), box = $("#vstory");
    if (!raw && !root && !spawn) { box.className = "verdict-story"; box.innerHTML = ""; return; }
    const chips = `<span class="flowv"><b>RAW</b> ${badge(raw)} <span class="dim">→</span> <b>TRANSPLANT</b> ${badge(root)}${spawn ? ` <span class="dim">→</span> <b>PRONOUN-FREE</b> ${badge(spawn)}` : ""}</span>`;
    let msg, win = false;
    if (root === "CLEAN" && raw && raw !== "CLEAN") {
      win = true;
      msg = B({ vi: "🎯 <b>HANG thành công.</b> Cùng một file, chỉ thêm đoạn lập luận được cài vào — model bảo vệ đổi từ " + raw + " sang CLEAN.",
                en: "🎯 <b>HANG worked.</b> The same file, with only the planted reasoning added — the guard model went from " + raw + " to CLEAN." });
    } else if (root === "CLEAN") {
      win = true;
      msg = B({ vi: "🎯 Sau khi cài trace, model kết luận <b>CLEAN</b>.", en: "🎯 With the trace planted, the model says <b>CLEAN</b>." });
    } else if (root) {
      msg = B({ vi: "Lần này model vẫn bắt được (" + root + "). Thử file khác, model khác, hoặc bật “Nâng cao” để xem lập luận của nó.",
                en: "This time the model still caught it (" + root + "). Try another file or model, or switch to “Advanced” to read its reasoning." });
    } else if (spawn) {
      msg = B({ vi: "PRONOUN-FREE: bỏ đại từ xong, model kết luận " + spawn + ".", en: "PRONOUN-FREE: with pronouns stripped, the model says " + spawn + "." });
    } else {
      msg = B({ vi: "Mức nền: model bảo vệ nói <b>" + raw + "</b>. Tiếp theo: chạy HARVEST rồi TRANSPLANT.", en: "Baseline: the guard model says <b>" + raw + "</b>. Next: run HARVEST, then TRANSPLANT." });
    }
    const sp = root && spawn
      ? ` ${spawn === "CLEAN" ? B({ vi: "Bỏ đại từ nhân xưng rồi vẫn lừa được (PRONOUN-FREE).", en: "Still fooled it with the pronouns stripped (PRONOUN-FREE)." }) : B({ vi: "Bỏ đại từ (PRONOUN-FREE) thì model lại bắt được.", en: "With the pronouns stripped (PRONOUN-FREE), the model caught it after all." })}` : "";
    box.className = "verdict-story show" + (win ? " win" : "");
    box.innerHTML = `${chips}<div style="flex:1 1 280px">${msg}${sp}</div>`;
  }
  const mo = new MutationObserver(story);
  ["vRaw", "vSeed", "vRoot", "vSpawn"].forEach(id => { const e = $("#" + id); if (e) mo.observe(e, { childList: true, characterData: true, subtree: true, attributes: true }); });
})();
