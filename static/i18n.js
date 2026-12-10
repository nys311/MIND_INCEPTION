"use strict";
/* Language switch (Vietnamese default · English) shared by every page.
 *
 * Text that exists in both languages is written as two sibling spans
 *     <span class="vi">…</span><span class="en">…</span>
 * and style.css shows the one matching <html data-lang>. Switching is therefore instant, never
 * reloads, and never throws away a result already on screen. JS that builds HTML uses
 * LANG.both({vi, en}); JS that sets plain text (an <option>, a title) uses LANG.t({vi, en}) and
 * re-renders on the "langchange" event.
 *
 * Only the new chrome and the plain-language explanations are bilingual; the older pages'
 * long English body text (Recorded runs, Defense dashboard…) stays English. */
(function () {
  const KEY = "hang_lang", root = document.documentElement;
  let cur = "vi";
  try {
    const q = new URLSearchParams(location.search).get("lang");      // ?lang=en shares a link in English
    if (q === "en" || q === "vi") localStorage.setItem(KEY, q);
    cur = localStorage.getItem(KEY) || "vi";
  } catch (e) { /* private mode */ }
  if (cur !== "en") cur = "vi";
  root.setAttribute("data-lang", cur); root.lang = cur;

  const esc = s => (s ?? "").toString().replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const paint = () => {
    document.querySelectorAll("#mlLang [data-l]").forEach(b => b.classList.toggle("on", b.dataset.l === cur));
    const t = document.querySelector("title[data-vi]");               // pages whose <title> has both languages
    if (t) document.title = t.dataset[cur] || t.textContent;
  };
  function set(l) {
    cur = l === "en" ? "en" : "vi";
    try { localStorage.setItem(KEY, cur); } catch (e) { /* ignore */ }
    root.setAttribute("data-lang", cur); root.lang = cur; paint();
    window.dispatchEvent(new CustomEvent("langchange", { detail: cur }));
  }
  window.LANG = {
    get: () => cur, set,
    t: x => x == null ? "" : typeof x === "string" ? x : (x[cur] || x.vi || x.en || ""),
    both: x => x == null ? "" : typeof x === "string" ? esc(x)
      : `<span class="vi">${esc(x.vi || x.en)}</span><span class="en">${esc(x.en || x.vi)}</span>`,
    // a pair whose parts may contain markup we wrote ourselves (never user data)
    bothHTML: x => `<span class="vi">${x.vi}</span><span class="en">${x.en}</span>`,
  };
  const wire = () => { document.querySelectorAll("#mlLang [data-l]").forEach(b => b.onclick = () => set(b.dataset.l)); paint(); };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", wire); else wire();
})();
