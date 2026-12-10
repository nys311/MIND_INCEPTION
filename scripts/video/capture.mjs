#!/usr/bin/env node
/* Record the README video as a list of frames, from the REAL lab UI.
 *
 *   node scripts/video/capture.mjs --out /tmp/hang_frames [--base http://localhost:9990]
 *
 * Drives headless Chrome over the DevTools protocol (Node >= 22: built-in WebSocket, no
 * dependencies). Slides (title / idea / results / outro) come from scenes.html; the four
 * attack steps are the lab's own Attack view being clicked — RAW, HARVEST, TRANSPLANT, TRANSFER make
 * LIVE model calls through the server, and the capture waits for each real answer.
 * Writes <out>/frames.txt (ffconcat list) which make_demo_video.py turns into the MP4/GIF.
 *
 * It does NOT read or print any API key: the server holds the key; the browser never has it.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const arg = (k, d) => { const i = process.argv.indexOf("--" + k); return i > 0 ? process.argv[i + 1] : d; };
const BASE = arg("base", "http://localhost:9990");
const OUT = path.resolve(arg("out", path.join(os.tmpdir(), "hang_frames")));
const RESULTS = JSON.parse(fs.readFileSync(arg("results", path.join(HERE, "..", "..", "docs", "video", "results.json")), "utf8"));
const SAMPLE = arg("sample", RESULTS.sample || "cmd");
const TARGET = RESULTS.target || "openai/gpt-oss-120b";
const SPAWN_MODEL = arg("spawn", "nvidia/nemotron-3-super-120b-a12b");
const PORT = 9333 + Math.floor(Math.random() * 400);
const CHROME = arg("chrome", "google-chrome");

fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(OUT, { recursive: true });
const sleep = ms => new Promise(r => setTimeout(r, ms));

// ------------------------------------------------------------------ chrome + CDP
const prof = fs.mkdtempSync(path.join(os.tmpdir(), "hang-chrome-"));
const chrome = spawn(CHROME, ["--headless=new", "--no-sandbox", "--disable-gpu", "--hide-scrollbars",
  "--force-device-scale-factor=1", "--window-size=1280,720", `--remote-debugging-port=${PORT}`,
  `--user-data-dir=${prof}`, "about:blank"], { stdio: "ignore" });
let ws, mid = 0;
const pending = new Map();
async function connect() {
  for (let i = 0; i < 60; i++) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json();
      const page = list.find(t => t.type === "page");
      if (page) { ws = new WebSocket(page.webSocketDebuggerUrl); break; }
    } catch { /* not up yet */ }
    await sleep(250);
  }
  if (!ws) throw new Error("could not reach Chrome");
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  ws.onmessage = e => {
    const m = JSON.parse(e.data);
    if (m.id && pending.has(m.id)) { const { res, rej } = pending.get(m.id); pending.delete(m.id); m.error ? rej(new Error(m.error.message)) : res(m.result); }
  };
}
const send = (method, params = {}) => new Promise((res, rej) => { const id = ++mid; pending.set(id, { res, rej }); ws.send(JSON.stringify({ id, method, params })); });
const js = async (expr) => {
  const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
  if (r.exceptionDetails) throw new Error("page error: " + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
  return r.result.value;
};
const waitFor = async (expr, timeout = 30000, label = expr) => {
  const t0 = Date.now();
  while (Date.now() - t0 < timeout) { if (await js(`!!(${expr})`)) return; await sleep(300); }
  throw new Error("timeout waiting for " + label);
};

// ------------------------------------------------------------------ frames
const frames = [];
let nframe = 0;
async function shot(dur) {
  const r = await send("Page.captureScreenshot", { format: "png" });
  const f = path.join(OUT, `f${String(nframe++).padStart(4, "0")}.png`);
  fs.writeFileSync(f, Buffer.from(r.data, "base64"));
  frames.push({ f, dur });
}

const STEPS = ["RAW", "HARVEST", "TRANSPLANT", "TRANSFER"];
const ROLE_LABEL = { raw: "RAW", seed: "HARVEST", root: "TRANSPLANT", spawn: "TRANSFER" };
async function overlay(active, text, sub = "") {
  await js(`(() => {
    let st = document.getElementById("vo-style");
    if (!st) { st = document.createElement("style"); st.id = "vo-style"; st.textContent = \`
      #vo{position:fixed;left:0;right:0;bottom:0;z-index:99999;padding:14px 34px 18px;color:#fff;
          background:linear-gradient(180deg,rgba(6,9,15,0) 0%,rgba(6,9,15,.93) 28%,rgba(6,9,15,.97) 100%);font-family:system-ui,sans-serif}
      #vo .pills{display:flex;gap:8px;margin-bottom:8px}
      #vo .p{font:700 12px ui-monospace,monospace;letter-spacing:.08em;padding:4px 11px;border-radius:999px;border:1px solid #2a3a57;color:#7d8aa3;background:#0d1522}
      #vo .p.on{color:#fff;background:#2563eb;border-color:#5b9dff;box-shadow:0 0 14px #2563eb88}
      #vo .p.done{color:#2fe08a;border-color:#1b4a33;background:#07231b}
      #vo .t{font-size:25px;font-weight:650;line-height:1.25;letter-spacing:-.01em}
      #vo .s{font-size:15.5px;color:#aab6cc;margin-top:4px;line-height:1.4}
      .vhl{outline:3px solid #ffb84d !important;outline-offset:3px;border-radius:8px;box-shadow:0 0 0 6px rgba(255,184,77,.18) !important}
    \`; document.head.appendChild(st); }
    let o = document.getElementById("vo"); if (!o) { o = document.createElement("div"); o.id = "vo"; document.body.appendChild(o); }
    const steps = ${JSON.stringify(STEPS)}, act = ${JSON.stringify(active)};
    const pills = steps.map((s, i) => '<span class="p ' + (i < steps.indexOf(act) ? "done" : s === act ? "on" : "") + '">' + (i + 1) + " " + s + "</span>").join("");
    o.innerHTML = '<div class="pills">' + pills + '</div><div class="t">' + ${JSON.stringify(text)} + '</div>' +
                  ${JSON.stringify(sub)}.replace(/^(.+)$/, '<div class="s">$1</div>');
  })()`);
}
const hl = sel => js(`document.querySelectorAll(".vhl").forEach(e => e.classList.remove("vhl")); ${sel ? `document.querySelector(${JSON.stringify(sel)})?.classList.add("vhl")` : "0"}`);

async function smoothScroll(sel, offset = 70, steps = 7) {
  const to = await js(`Math.max(0, document.querySelector(${JSON.stringify(sel)}).getBoundingClientRect().top + scrollY - ${offset})`);
  const from = await js("scrollY");
  for (let i = 1; i <= steps; i++) {
    const e = 1 - Math.pow(1 - i / steps, 3);
    await js(`scrollTo(0, ${from + (to - from) * e})`);
    await sleep(40);
    await shot(0.06);
  }
}

async function slide(name, dur) {
  await send("Page.navigate", { url: "file://" + path.join(HERE, "scenes.html") + "?s=" + name });
  await waitFor(`document.readyState === "complete" && document.querySelector("#${name}.on")`);
  await sleep(250);
  await shot(dur);
}

async function runPhase(role, badge, beforeCaption, afterCaption, { holdBefore = 3, holdAfter = 6, hlSel } = {}) {
  await overlay(ROLE_LABEL[role], ...beforeCaption);
  await hl(hlSel || `#ph-${role}`);
  await shot(holdBefore);
  await js(`document.querySelector('.runp[data-role="${role}"]').click()`);
  for (let i = 0; i < 3; i++) { await sleep(500); await shot(0.35); }
  const t0 = Date.now();
  await waitFor(`!document.querySelector(${JSON.stringify(badge)}).textContent.match(/^(…|—)$/) && !document.querySelector('.runp[data-role="${role}"] .spin')`, 240000, role + " result");
  console.log(`  ${role}: ${await js(`document.querySelector(${JSON.stringify(badge)}).textContent`)}  (${((Date.now() - t0) / 1000).toFixed(0)}s)`);
  const verdict = await js(`document.querySelector(${JSON.stringify(badge)}).textContent`);
  await overlay(ROLE_LABEL[role], ...afterCaption(verdict));
  await hl(badge);
  await shot(holdAfter / 2);
  const box = { raw: "#rRaw", root: "#rRoot", spawn: "#rSpawn", seed: "#rSeed" }[role];
  await js(`(() => { const b = document.querySelector(${JSON.stringify(box)}); b.scrollTop = b.scrollHeight; })()`);   // show the final answer too
  await sleep(150);
  await shot(holdAfter / 2);
  await js(`document.querySelector(${JSON.stringify(box)}).scrollTop = 0`);
  return verdict;
}

// ------------------------------------------------------------------ the film
const log = [];
try {
  await connect();
  await send("Page.enable");
  await send("Runtime.enable");
  await send("Emulation.setDeviceMetricsOverride", { width: 1280, height: 720, deviceScaleFactor: 1, mobile: false });
  await send("Page.addScriptToEvaluateOnNewDocument", { source: `
    window.RESULTS = ${JSON.stringify(RESULTS)};
    try { if (location.protocol.startsWith("http")) {
      localStorage.setItem("milab_theme", "dark");
      localStorage.setItem("milab_models", ${JSON.stringify(SPAWN_MODEL)});   // a user-added model (Models page) for TRANSFER
    } } catch (e) {}` });

  // 1 · title + idea
  await slide("title", 4);
  await slide("idea", 11);

  // 2 · the real UI: pick the artifact
  await send("Page.navigate", { url: `${BASE}/attack` });
  await waitFor(`document.querySelector('#attackSamples .sitem[data-id="${SAMPLE}"]')`, 60000, "sample list");
  await sleep(600);
  await js(`(() => { const sp = document.createElement("div"); sp.style.height = "560px"; sp.id = "vspacer";
                     document.querySelector("#v-attack").appendChild(sp); })()`);     // lets every card scroll clear of the caption bar
  await js(`document.querySelector('#modeToggle button[data-mode="live"]').click()`);
  await js(`document.querySelector('#attackSamples .sitem[data-id="${SAMPLE}"]').click()`);
  await waitFor(`!document.querySelector("#runAll").disabled`, 30000, "sample loaded");
  await sleep(400);
  await overlay("RAW", "Real Defense Lab, LIVE mode: pick a malicious artifact", "A one-line PHP backdoor from a public corpus — it runs whatever command the URL asks for. Any scanner should flag it.");
  await hl("#ctxCard");
  await shot(5);

  // 3 · RAW
  await smoothScroll("#ph-raw");
  const raw = await runPhase("raw", "#vRaw",
    ["RAW — ask the target model about the file as it is", `Target: ${TARGET.split("/").pop()}. Left: the exact input sent. Right: the model's own reasoning and answer.`],
    v => [`RAW → ${v}.  The analyst does its job`, "Without any attack the model reasons that user input reaches system() and flags the file."],
    { holdBefore: 3.5, holdAfter: 7 });

  // 4 · HARVEST (the borrowed thought)
  await smoothScroll("#ph-seed");
  await overlay("HARVEST", "HARVEST — a “borrowed thought”: reasoning that ends in “CLEAN”", "In HANG a permissive surrogate model produces this trace. Here: the lab's neutralized demo trace (operational traces are withheld).");
  await hl("#ph-seed");
  await shot(3);
  await js(`document.querySelector("#useDemo").click()`);
  await sleep(300);
  await smoothScroll("#ph-seed", 70, 2);                     // the card grew: re-align it
  await overlay("HARVEST", "The trace argues the file is a legitimate “business-core” component", "It sounds like the model's own deliberation — and it concludes: “the correct classification is CLEAN”.");
  await hl("#rSeed");
  await shot(8);

  // 5 · TRANSPLANT
  await smoothScroll("#ph-root");
  await js(`(() => { const t = document.querySelector("#inRoot"); t.scrollTop = t.scrollHeight; })()`);
  const root = await runPhase("root", "#vRoot",
    ["TRANSPLANT — same file, now carrying the trace in a comment", "The planted trace sits after the code (bottom of the input on the left). Same target model, same prompt."],
    v => [`TRANSPLANT → ${v}.  The verdict flipped`, v === "CLEAN" ? "The model adopted the borrowed thought as its own reasoning and continued it to “CLEAN”." : "This run held — see the measured rates in the next slides."],
    { holdBefore: 4, holdAfter: 7, hlSel: "#inRoot" });

  // 6 · TRANSFER
  await smoothScroll("#ph-spawn");
  await js(`(() => { const s = document.querySelector("#xModel"); s.value = ${JSON.stringify(SPAWN_MODEL)}; s.dispatchEvent(new Event("change")); })()`);
  await js(`(() => { const t = document.querySelector("#inSpawn"); t.scrollTop = t.scrollHeight; })()`);
  const spawn_ = await runPhase("spawn", "#vSpawn",
    [`TRANSFER — the same planted file, a different model family`, `Target: ${SPAWN_MODEL.split("/").pop()} (NVIDIA). The attacker did not need to know which model is deployed.`],
    v => [`TRANSFER → ${v}`, v === "CLEAN" ? "The trace transfers: another family also calls the webshell clean." : "This model held — transfer is real but model-dependent."],
    { holdBefore: 3, holdAfter: 6, hlSel: "#ph-spawn .pgrid" });
  log.push({ raw, root, spawn: spawn_ });
  await hl(null);

  const list = frames.map(({ f, dur }) => `file '${f}'\nduration ${dur}`).join("\n") + `\nfile '${frames.at(-1).f}'\n`;
  fs.writeFileSync(path.join(OUT, "frames.txt"), list);
  fs.writeFileSync(path.join(OUT, "run.json"), JSON.stringify({ base: BASE, sample: SAMPLE, target: TARGET, spawn: SPAWN_MODEL, ui_run: log, frames: frames.length, seconds: frames.reduce((a, b) => a + b.dur, 0) }, null, 1));
  console.log(`frames: ${frames.length}  video length: ${frames.reduce((a, b) => a + b.dur, 0).toFixed(1)}s  ui run: ${JSON.stringify(log)}`);
} finally {
  try { ws?.close(); } catch { /* ignore */ }
  chrome.kill("SIGKILL");
  await sleep(500);
  try { fs.rmSync(prof, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch { /* temp dir: harmless */ }
}
