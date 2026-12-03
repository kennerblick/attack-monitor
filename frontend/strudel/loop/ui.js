// HTML-Bausteine der Loop Machine (nur Darstellung, Ereignisse bindet app.js über data-Attribute).
import { GENRES, KEYS } from "../genres/index.js";
import { PROGRESSIONS, progressionLabel, chordRoot, degreeToMidi, noteName, isChordTone, cycleBars } from "./music.js";
import { INSTRUMENTS, PADS, HARMONY, layerLabel, findGenre, findVariant, barUsage } from "./layers.js";

const esc = s => String(s).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
const chip = (attr, value, label, on, extra = "") => `<button class="chip" ${attr}="${esc(value)}" aria-pressed="${on}" ${extra}>${label}</button>`;

// Tastenreihen nach physischer Position (e.code), beschriftet für deutsche Tastaturen
export const KEY_ROWS = [
  { codes: ["KeyZ", "KeyX", "KeyC", "KeyV", "KeyB", "KeyN", "KeyM"], labels: "YXCVBNM", from: -7 },
  { codes: ["KeyA", "KeyS", "KeyD", "KeyF", "KeyG", "KeyH", "KeyJ"], labels: "ASDFGHJ", from: 0 },
  { codes: ["KeyQ", "KeyW", "KeyE", "KeyR", "KeyT", "KeyY", "KeyU"], labels: "QWERTZU", from: 7 },
];
export const keyForCode = code => {
  for (const row of KEY_ROWS) { const i = row.codes.indexOf(code); if (i >= 0) return row.from + i; }
  return null;
};
export const PAD_CODES = PADS.map((_, i) => `Digit${i + 1}`);

export function themeHtml(s) {
  const genre = findGenre(s.genre);
  return {
    genres: GENRES.map(g => chip("data-genre", g.key, g.name, g === genre, `style="--c:${g.color}"`)).join(""),
    variants: genre.variants.map(v => `<option value="${v.key}" ${v.key === s.variant ? "selected" : ""}>${esc(v.name)} · ${v.bpm} BPM · ${v.key0} ${v.scale}</option>`).join(""),
    keys: KEYS.map(k => chip("data-key", k, k, k === s.key)).join(""),
    progressions: PROGRESSIONS.map(p => chip("data-prog", p.key, progressionLabel(p), p.key === s.progression)).join(""),
    bars: [1, 2, 4].map(b => chip("data-bars", b, `${b} Takt${b > 1 ? "e" : ""}`, b === s.loopBars)).join(""),
    insts: INSTRUMENTS.map(i => chip("data-inst", i.key, i.name, i.key === s.inst)).join(""),
  };
}

// Kanal-Ansicht: je Spur eine Zeile mit allen Takten des Gesamtzyklus (erweiterte Loop-Länge);
// Linien markieren die eigene Loop-Länge (Standard) der Spur, Spalten-Kopf zeigt Takt und Akkord.
export function channelsHtml(s, recTarget) {
  const total = cycleBars(s.variation / 100);
  const head = `<div class="ch head"><span></span><b>Kanal</b><div class="bars" style="--n:${total}">${Array.from({ length: total }, (_, c) =>
    `<i data-col="${c}">${c + 1}<small>${chordName(s, c)}</small></i>`).join("")}</div><span>Pegel</span><span></span><span></span></div>`;
  if (!s.layers.length) return `${head}<p class="empty">Noch keine Kanäle: Thema laden, aus der Bibliothek wählen oder einspielen.</p>`;
  return head + s.layers.map(l => {
    const recorded = l.kind === "notes" || l.kind === "drums";
    const cells = barUsage(l, s).map((u, c) => {
      const cls = [u.n === Infinity ? "full" : u.n ? "hit" : "", u.rep ? `v${u.rep}` : "", recorded && c % l.bars === 0 ? "loop" : ""].filter(Boolean).join(" ");
      const title = u.n === Infinity ? "spielt durchgehend" : `${u.n} Töne${u.rep ? ` · Variation ${u.rep}` : ""}`;
      return `<i class="${cls}" data-col="${c}" title="Takt ${c + 1}: ${title}"></i>`;
    }).join("");
    const len = recorded ? `${l.bars} T` : "∞";
    return `<div class="ch k-${l.kind}${l.mute ? " muted" : ""}${recTarget === l.id ? " target" : ""}" data-id="${l.id}">
      <button class="mute" data-act="mute" aria-pressed="${l.mute}" title="Stumm">M</button>
      <b class="name" title="${esc(layerLabel(l))}">${esc(layerLabel(l))}<small>${l.kind === "track" ? (l.theme ? "Thema" : "Bibliothek") : l.kind === "harmony" ? "Harmonie" : "eingespielt"} · ${len}</small></b>
      <div class="bars" style="--n:${total}">${cells}</div>
      <input type="range" min="0" max="150" value="${l.gain}" data-act="gain" aria-label="Pegel ${esc(layerLabel(l))}">
      ${recorded ? '<button data-act="overdub" title="In diesen Kanal dazuspielen">⊕</button>' : "<span></span>"}
      <button class="del" data-act="del" aria-label="Kanal löschen">✕</button>
    </div>`;
  }).join("");
}

function chordName(s, bar) {
  const scale = findVariant(findGenre(s.genre), s.variant).scale;
  const root = chordRoot(s.roots(), bar);
  const midi = degreeToMidi(root, s.key, scale, 3);
  const minor = degreeToMidi(root + 2, s.key, scale, 3) - midi === 3;
  const dim = degreeToMidi(root + 4, s.key, scale, 3) - midi === 6;
  return `${noteName(midi).replace(/-?\d+$/, "")}${dim ? "°" : minor ? "m" : ""}`;
}

export function libraryHtml(s) {
  const genre = findGenre(s.genre);
  const harmony = `<div class="lib-group"><h3>Harmonie <em>folgt der Akkordfolge</em></h3>${HARMONY.map(h =>
    `<button data-lib="harmony:${h.key}">${esc(h.label)}</button>`).join("")}</div>`;
  const groups = [genre, ...GENRES.filter(g => g !== genre)].map(g => `<div class="lib-group" style="--c:${g.color}"><h3>${esc(g.name)}</h3>${g.tracks.map(t =>
    `<button data-lib="track:${g.key}:${t.key}">${esc(t.label)}</button>`).join("")}</div>`);
  return harmony + groups.join("");
}

// Bildschirm-Klaviatur: Tasten sind Stufen relativ zum aktuellen Akkord; Akkordtöne sind hervorgehoben
export function keyboardHtml(s, bar, instOctave) {
  const variant = findVariant(findGenre(s.genre), s.variant);
  const root = chordRoot(s.roots(), bar);
  return KEY_ROWS.map(row => row.codes.map((code, i) => {
    const k = row.from + i;
    const note = noteName(degreeToMidi(root + k, s.key, variant.scale, instOctave));
    return `<button class="key${isChordTone(k) ? " chord" : ""}${k % 7 === 0 ? " root" : ""}" data-k="${k}"><b>${note}</b><kbd>${row.labels[i]}</kbd></button>`;
  }).join("")).join("");
}

export const padsHtml = () => PADS.map((p, i) => `<button class="pad" data-pad="${p.s}"><b>${p.label}</b><kbd>${i + 1}</kbd></button>`).join("");

// Loop-Ring: vier Segmente = vier Takte der Akkordfolge
export const ringHtml = s => [0, 1, 2, 3].map(b => `<span class="seg s${b}" data-bar="${b}">${chordName(s, b)}</span>`).join("");
