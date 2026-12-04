// Strudel Loop Machine: Grundthema wie in der Groove Machine laden, dann Spuren stapeln –
// aus der Bibliothek, über die Pads oder das Begleit-Keyboard eingespielt (passt sich der Akkordfolge an).
import { SAMPLE_BANKS } from "../genres/index.js";
import { buildCode, findGenre, findVariant, progression, instrument, layerLabel } from "./layers.js";
import { defaultProgression, cycleBars } from "./music.js";
import { createRecorder } from "./recorder.js";
import { loadSession, saveSession, exportSession, importSession, defaultSession } from "./session.js";
import { themeHtml, channelsHtml, libraryHtml, keyboardHtml, padsHtml, ringHtml, keyForCode, PAD_CODES } from "./ui.js";
import { createFx } from "../fx.js";
import { createLiveView } from "../live.js";

const $ = id => document.getElementById(id);
const session = loadSession();
const state = Object.assign(session ?? defaultSession(), {
  roots: () => progression(state.progression).roots,
  scale: () => findVariant(findGenre(state.genre), state.variant).scale,
  bank: () => findVariant(findGenre(state.genre), state.variant).bank,
});
const rt = { playing: false, ready: false, repl: null, audio: null, timer: null, bar: -1, col: -1, undo: [], pattern: null };
// Live-Code mit Markierung der klingenden Stellen (wie Groove Machine); Bank und Skala klingen nicht selbst
const live = createLiveView({
  code: $("code"), bar: $("bar"), beats: $("beats"), cycle: $("cycle"),
  ignore: text => text === state.bank() || text.includes(":"),
});
createFx(state); // stellt window.grooveFx für die Regler bereit

const persistable = () => { const { roots, scale, bank, ...data } = state; return data; };
const persist = () => saveSession(persistable());
const status = (text, cls = "") => { $("status").textContent = text; $("status").className = `status ${cls}`; };

function apply() {
  persist();
  clearTimeout(rt.timer);
  if (!rt.playing) { rt.pattern = null; live.show(buildCode(state)); return; }
  rt.timer = setTimeout(async () => {
    const result = await rt.repl.evaluate(buildCode(state, { live: true }));
    if (!rt.playing) { rt.repl.stop(); return; }
    if (result) rt.pattern = result;
    live.show(buildCode(state), rt.pattern, rt.repl.scheduler);
  }, 120);
}

function change(fn, { snapshot = false } = {}) {
  if (snapshot) rt.undo = [...rt.undo.slice(-19), JSON.stringify(state.layers)];
  fn();
  render();
  apply();
}

async function ensureAudio() {
  rt.audio ||= window.initAudio();
  await rt.audio;
  await window.getAudioContext().resume();
  if (rt.ready) recorder.warmup();
}

async function togglePlay() {
  if (!rt.ready) { status("Samples werden noch geladen …"); return; }
  rt.playing = !rt.playing;
  $("play").classList.toggle("on", rt.playing);
  if (rt.playing) { await ensureAudio(); apply(); status("▶ läuft – Aufnahme mit Enter oder ●", "ok"); }
  else { clearTimeout(rt.timer); rt.repl.stop(); if (recorder.active) recorder.toggle(); status("Gestoppt"); }
}

const addLayer = layer => change(() => state.layers.push({ id: state.nextId++, mute: false, gain: 100, ...layer }), { snapshot: true });

function loadTheme() {
  const genre = findGenre(state.genre), variant = findVariant(genre, state.variant);
  change(() => {
    Object.assign(state, { key: variant.key0, bpm: variant.bpm, progression: defaultProgression(variant.scale) });
    state.layers = state.layers.filter(l => !l.theme);
    const themed = variant.on.map(track => ({ id: state.nextId++, kind: "track", genre: genre.key, variant: variant.key, track, theme: true, mute: false, gain: 100 }));
    state.layers.unshift(...themed);
  }, { snapshot: true });
  status(`Thema geladen: ${genre.name} · ${variant.name}`, "ok");
}

const recorder = createRecorder({
  state, scheduler: () => rt.repl?.scheduler,
  onChange: () => render(),
  onCommit: ({ notes, drums, bars, target }) => {
    if (!notes.length && !drums.length) { status("Nichts eingespielt – Aufnahme verworfen"); return; }
    change(() => {
      const into = target && state.layers.find(l => l.id === target.id);
      if (into && into.kind === "notes" && notes.length) { into.events.push(...notes); notes.length = 0; }
      if (into && into.kind === "drums" && drums.length) { into.events.push(...drums); drums.length = 0; }
      const add = l => state.layers.push({ id: state.nextId++, mute: false, gain: 100, bars, ...l });
      if (notes.length) add({ kind: "notes", inst: state.inst, events: notes });
      if (drums.length) add({ kind: "drums", events: drums });
    }, { snapshot: true });
    status("Aufnahme übernommen", "ok");
  },
});

async function record(target = null) {
  if (!rt.playing) await togglePlay();
  // Nach dem Start braucht der Scheduler einen Moment (Auswertung läuft verzögert)
  for (let i = 0; i < 40 && rt.playing && !rt.repl.scheduler.started; i++) await new Promise(r => setTimeout(r, 50));
  if (rt.playing) recorder.toggle(target);
}

function render() {
  const h = themeHtml(state);
  $("genres").innerHTML = h.genres;
  $("variant").innerHTML = h.variants;
  $("keys").innerHTML = h.keys;
  $("progs").innerHTML = h.progressions;
  $("bars").innerHTML = h.bars;
  $("insts").innerHTML = h.insts;
  $("bpm").value = state.bpm;
  $("bpm-out").textContent = state.bpm;
  $("variation").value = state.variation;
  $("variation-out").textContent = `${state.variation}%`;
  $("channels").innerHTML = channelsHtml(state, recorder.active?.target?.id);
  rt.col = -1;
  $("loop-std").textContent = `${state.loopBars} Takt${state.loopBars > 1 ? "e" : ""}`;
  $("loop-ext").textContent = `${cycleBars(state.variation / 100)} Takte`;
  $("ring-segs").innerHTML = ringHtml(state);
  $("undo").disabled = !rt.undo.length;
  document.documentElement.style.setProperty("--theme", findGenre(state.genre).color);
  renderKeyboard();
}
function renderKeyboard() { $("keyboard").innerHTML = keyboardHtml(state, Math.max(0, rt.bar), instrument(state.inst).octave); }

// Klick-Bindungen über Delegation, damit render() nur HTML tauschen muss
function bindUi() {
  $("genres").onclick = e => { const b = e.target.closest("[data-genre]"); if (b) { state.genre = b.dataset.genre; state.variant = findGenre(state.genre).variants[0].key; loadTheme(); } };
  $("variant").onchange = e => { state.variant = e.target.value; loadTheme(); };
  $("keys").onclick = e => { const b = e.target.closest("[data-key]"); if (b) change(() => { state.key = b.dataset.key; }); };
  $("progs").onclick = e => { const b = e.target.closest("[data-prog]"); if (b) change(() => { state.progression = b.dataset.prog; }); };
  $("bars").onclick = e => { const b = e.target.closest("[data-bars]"); if (b) change(() => { state.loopBars = Number(b.dataset.bars); }); };
  $("insts").onclick = e => { const b = e.target.closest("[data-inst]"); if (b) change(() => { state.inst = b.dataset.inst; }); };
  $("bpm").oninput = e => { state.bpm = Number(e.target.value); $("bpm-out").textContent = state.bpm; apply(); };
  $("variation").oninput = e => { state.variation = Number(e.target.value); $("variation-out").textContent = `${state.variation}%`; render(); apply(); };
  $("library").innerHTML = libraryHtml(state);
  $("library").onclick = e => {
    const b = e.target.closest("[data-lib]");
    if (!b) return;
    const [kind, a, c] = b.dataset.lib.split(":");
    addLayer(kind === "harmony" ? { kind, harmony: a } : { kind, genre: a, track: c, theme: false });
    status(`Hinzugefügt: ${b.textContent}`, "ok");
  };
  $("channels").onclick = e => {
    const b = e.target.closest("[data-act]");
    const layer = b && state.layers.find(l => l.id === Number(b.closest(".ch").dataset.id));
    if (!layer) return;
    if (b.dataset.act === "mute") change(() => { layer.mute = !layer.mute; });
    if (b.dataset.act === "del") { change(() => { state.layers = state.layers.filter(l => l !== layer); }, { snapshot: true }); status(`Gelöscht: ${layerLabel(layer)} (rückgängig mit ↶)`); }
    if (b.dataset.act === "overdub") record(layer);
  };
  $("channels").oninput = e => {
    if (e.target.dataset.act !== "gain") return;
    state.layers.find(l => l.id === Number(e.target.closest(".ch").dataset.id)).gain = Number(e.target.value);
    apply();
  };
  $("pads").innerHTML = padsHtml();
  const press = (sel, fn) => $(sel).addEventListener("pointerdown", async e => {
    const b = e.target.closest("button");
    if (!b) return;
    e.preventDefault();
    await ensureAudio();
    flash(b);
    fn(b);
  });
  press("pads", b => recorder.playPad(b.dataset.pad));
  press("keyboard", b => recorder.playKey(Number(b.dataset.k)));
  $("play").onclick = togglePlay;
  $("rec").onclick = () => record();
  $("undo").onclick = undo;
  $("export").onclick = () => exportSession(persistable());
  $("import").onchange = async e => {
    try { const s = await importSession(e.target.files[0]); change(() => Object.assign(state, s), { snapshot: true }); status("Session geladen", "ok"); }
    catch (err) { status(`Datei nicht lesbar: ${err.message}`, "bad"); }
    e.target.value = "";
  };
  $("clear").onclick = () => change(() => { state.layers = []; }, { snapshot: true });
  $("copy").onclick = () => navigator.clipboard.writeText(buildCode(state));
  $("repl").onclick = () => window.open(`https://strudel.cc/#${btoa(unescape(encodeURIComponent(buildCode(state))))}`, "_blank", "noopener");
  bindMacros();
}
const flash = el => { el.classList.add("hit"); setTimeout(() => el.classList.remove("hit"), 140); };

function undo() {
  if (!rt.undo.length) return;
  change(() => { state.layers = JSON.parse(rt.undo.pop()); });
  status("Rückgängig gemacht");
}

function bindMacros() {
  document.querySelectorAll("[data-macro]").forEach(input => {
    const out = input.parentElement.querySelector("output");
    const show = () => { const v = state.macro[input.dataset.macro]; out.textContent = input.dataset.macro !== "filter" ? `${v}%` : Math.abs(v) <= 2 ? "offen" : v < 0 ? `LP ${-v}%` : `HP ${v}%`; };
    input.value = state.macro[input.dataset.macro];
    input.addEventListener("input", () => { state.macro[input.dataset.macro] = Number(input.value); show(); persist(); live.show(buildCode(state), rt.pattern, rt.pattern && rt.repl.scheduler); });
    show();
  });
}

addEventListener("keydown", e => {
  if (e.target.matches("input:not([type=range]), textarea, select") || e.ctrlKey || e.metaKey || e.altKey) return;
  if (e.code === "Space") { e.preventDefault(); togglePlay(); return; }
  if (e.repeat) return;
  if (e.code === "Enter") { e.preventDefault(); record(); return; }
  if (e.code === "Backspace") { e.preventDefault(); undo(); return; }
  const k = keyForCode(e.code);
  const pad = PAD_CODES.indexOf(e.code);
  if (k == null && pad < 0) return;
  e.preventDefault();
  ensureAudio().then(() => {
    if (k != null) { recorder.playKey(k); flashSel(`[data-k="${k}"]`); }
    else { const b = $("pads").children[pad]; recorder.playPad(b.dataset.pad); flash(b); }
  });
});
const flashSel = sel => { const el = $("keyboard").querySelector(sel); if (el) flash(el); };

// Anzeige je Frame: Ring-Zeiger, aktueller Takt/Akkord, Aufnahmezustand, Lauflicht in den Bahnen
function frame() {
  const t = rt.playing ? recorder.position() : null;
  const rec = recorder.tick();
  $("ring").style.setProperty("--p", t == null ? 0 : (t % 4) / 4);
  const bar = t == null ? -1 : Math.floor(t) % 4;
  if (bar !== rt.bar) {
    rt.bar = bar;
    $("ring-segs").querySelectorAll(".seg").forEach(el => el.classList.toggle("on", Number(el.dataset.bar) === bar));
    renderKeyboard();
  }
  $("rec").className = `rec ${rec?.phase ?? ""}`;
  $("rec-info").textContent = !rec ? (t == null ? "–" : `Takt ${Math.floor(t) + 1}`) : rec.phase === "armed" ? `Aufnahme in ${rec.beats} …` : `● ${Math.round(rec.progress * 100)}%`;
  const total = cycleBars(state.variation / 100);
  $("loop-std-bar").style.width = t == null ? "0" : `${((t % state.loopBars) / state.loopBars) * 100}%`;
  $("loop-ext-bar").style.width = t == null ? "0" : `${((t % total) / total) * 100}%`;
  const col = t == null ? -1 : Math.floor(t) % total;
  if (col !== rt.col) {
    $("channels").querySelectorAll(".now").forEach(el => el.classList.remove("now"));
    $("channels").querySelectorAll(`[data-col="${col}"]`).forEach(el => el.classList.add("now"));
    rt.col = col;
  }
  drawSpectrum(t != null);
  requestAnimationFrame(frame);
}

// Frequenz-Spektrum (logarithmische Achse) aus dem Analyser, den .analyze(1) im Pattern speist
const spectrum = $("spectrum"), sctx = spectrum.getContext("2d");
function drawSpectrum(active) {
  const w = spectrum.width = spectrum.clientWidth * devicePixelRatio;
  const h = spectrum.height = spectrum.clientHeight * devicePixelRatio;
  const data = active && rt.ready ? window.getAnalyzerData("frequency", 1) : null;
  const bins = 48, bw = w / bins;
  for (let i = 0; i < bins; i++) {
    const db = data ? data[Math.floor((data.length * 0.6) ** (i / bins))] : -140;
    const v = Math.max(0.03, Math.min(1, (db + 110) / 80));
    sctx.fillStyle = `hsl(${12 + (i / bins) * 32} 100% ${48 + v * 18}%)`;
    sctx.globalAlpha = 0.35 + v * 0.65;
    sctx.fillRect(i * bw + 1, h - v * h, bw - 2, v * h);
  }
}

bindUi();
render();
if (!session) loadTheme(); else apply();
requestAnimationFrame(frame);
status("Lade Samples …");
window.initStrudel({
  prebake: () => Promise.all(SAMPLE_BANKS.map(b => window.samples(b))),
  onEvalError: err => status(`Pattern-Fehler: ${err.message}`, "bad"),
})
  .then(r => { rt.repl = r; rt.ready = true; recorder.warmup(); status("Bereit: Play drücken oder Leertaste", "ok"); })
  .catch(err => status(`Audio-Engine konnte nicht starten: ${err.message}`, "bad"));
