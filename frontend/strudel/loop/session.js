// Session der Loop Machine: bleibt im Browser (localStorage), Export/Import als JSON-Datei.
// Beim Laden wird alles geprüft und auf bekannte Werte begrenzt (Datei kann von woanders stammen).
import { GENRES, KEYS } from "../genres/index.js";
import { PROGRESSIONS } from "./music.js";
import { INSTRUMENTS, PADS, HARMONY } from "./layers.js";

const STORE_KEY = "loop-session";
const LOOP_BARS = [1, 2, 4];
const MAX_EVENTS = 512;

const pick = (value, allowed, fallback) => (allowed.includes(value) ? value : fallback);
const num = (value, lo, hi, fallback) => (Number.isFinite(value) ? Math.min(hi, Math.max(lo, value)) : fallback);
const int = (value, lo, hi) => Number.isInteger(value) && value >= lo && value <= hi;

export function defaultSession() {
  const genre = GENRES[0], variant = genre.variants[0];
  return {
    genre: genre.key, variant: variant.key, key: variant.key0, bpm: variant.bpm, progression: "epic",
    loopBars: 2, inst: "piano", variation: 35, nextId: 1, layers: [],
    macro: { filter: 0, space: 25, echo: 20, drive: 0, volume: 80 },
  };
}

function cleanLayer(l, nextId) {
  if (!l || typeof l !== "object") return null;
  const base = { id: int(l.id, 1, 1e6) ? l.id : nextId, mute: l.mute === true, gain: num(l.gain, 0, 150, 100) };
  if (l.kind === "track") {
    const g = GENRES.find(x => x.key === l.genre);
    if (!g || !g.tracks.some(t => t.key === l.track)) return null;
    return { ...base, kind: "track", genre: g.key, track: l.track, theme: l.theme === true,
      variant: pick(l.variant, g.variants.map(v => v.key), g.variants[0].key) };
  }
  if (l.kind === "harmony") return HARMONY.some(h => h.key === l.harmony) ? { ...base, kind: "harmony", harmony: l.harmony } : null;
  if (l.kind !== "notes" && l.kind !== "drums") return null;
  const bars = pick(l.bars, LOOP_BARS, 2);
  const inRange = e => e && int(e.step, 0, bars * 16 - 1);
  const events = (Array.isArray(l.events) ? l.events : []).slice(0, MAX_EVENTS).filter(inRange)
    .filter(e => (l.kind === "notes" ? int(e.k, -7, 14) : PADS.some(p => p.s === e.s)))
    .map(e => (l.kind === "notes" ? { step: e.step, k: e.k } : { step: e.step, s: e.s }));
  return { ...base, kind: l.kind, bars, events, ...(l.kind === "notes" && { inst: pick(l.inst, INSTRUMENTS.map(i => i.key), "piano") }) };
}

export function cleanSession(raw) {
  const d = defaultSession();
  if (!raw || typeof raw !== "object") return d;
  const genre = GENRES.find(g => g.key === raw.genre) ?? GENRES[0];
  const s = {
    genre: genre.key,
    variant: pick(raw.variant, genre.variants.map(v => v.key), genre.variants[0].key),
    key: pick(raw.key, KEYS, d.key),
    bpm: Math.round(num(raw.bpm, 60, 180, d.bpm)),
    progression: pick(raw.progression, PROGRESSIONS.map(p => p.key), d.progression),
    loopBars: pick(raw.loopBars, LOOP_BARS, d.loopBars),
    inst: pick(raw.inst, INSTRUMENTS.map(i => i.key), d.inst),
    variation: num(raw.variation, 0, 100, d.variation),
    macro: Object.fromEntries(Object.entries(d.macro).map(([k, v]) => [k, num(raw.macro?.[k], k === "filter" ? -100 : 0, 100, v)])),
    nextId: 1, layers: [],
  };
  for (const l of Array.isArray(raw.layers) ? raw.layers.slice(0, 40) : []) {
    const layer = cleanLayer(l, s.nextId);
    if (layer && !s.layers.some(x => x.id === layer.id)) s.layers.push(layer);
    s.nextId = Math.max(s.nextId, (layer?.id ?? 0) + 1);
  }
  return s;
}

export function loadSession() {
  try {
    const raw = localStorage.getItem(STORE_KEY);
    return raw ? cleanSession(JSON.parse(raw)) : null;
  } catch { return null; }
}
export function saveSession(s) {
  try { localStorage.setItem(STORE_KEY, JSON.stringify(s)); } catch { /* privater Modus oder voll */ }
}

export function exportSession(s) {
  const blob = new Blob([JSON.stringify(s, null, 1)], { type: "application/json" });
  const a = Object.assign(document.createElement("a"), { href: URL.createObjectURL(blob), download: `loop-session-${new Date().toISOString().slice(0, 10)}.json` });
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}
export const importSession = async file => cleanSession(JSON.parse(await file.text()));
