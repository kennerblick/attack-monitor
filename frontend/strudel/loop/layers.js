// Spuren der Loop Machine und das daraus gebaute Strudel-Programm (rein, ohne DOM).
// Spurarten: track (Spur eines Genres, auch Grundthema), harmony (folgt der Akkordfolge),
// notes (eingespielte Keyboard-Melodie), drums (eingespielte Pads).
// Gespeichert werden nur Verweise und Ereignisse, nie Code – importierte Sessions können so nichts ausführen.
import { GENRES, trackCode } from "../genres/index.js";
import { chordRoot, melodyNotation, drumNotation, PROGRESSIONS, STEPS, cycleBars, takesFor } from "./music.js";
import { displayFx } from "../code.js";

// Keyboard-Klänge: params gehen 1:1 an superdough (Vorhören) und als Methodenkette ins Pattern
export const INSTRUMENTS = [
  { key: "piano", name: "Klavier", octave: 4, params: { s: "piano", release: 0.5, gain: 0.9 } },
  { key: "epiano", name: "E-Piano", octave: 4, params: { s: "triangle", attack: 0.005, decay: 0.6, sustain: 0.15, release: 0.3, lpf: 3200, gain: 0.55 } },
  { key: "pad", name: "Fläche", octave: 3, params: { s: "supersaw", attack: 0.25, release: 1.2, lpf: 1800, gain: 0.25 } },
  { key: "pluck", name: "Pluck", octave: 4, params: { s: "sawtooth", decay: 0.18, sustain: 0, lpf: 2400, lpq: 4, gain: 0.35 } },
  { key: "lead", name: "Lead", octave: 4, params: { s: "square", decay: 0.25, sustain: 0.2, lpf: 2800, gain: 0.25 } },
  { key: "bass", name: "Bass", octave: 2, params: { s: "sawtooth", decay: 0.25, sustain: 0.3, lpf: 600, lpq: 6, gain: 0.6 } },
];
export const PADS = [
  { s: "bd", label: "Kick" }, { s: "sd", label: "Snare" }, { s: "cp", label: "Clap" }, { s: "hh", label: "Hi-Hat" },
  { s: "oh", label: "Open Hat" }, { s: "rim", label: "Rim" }, { s: "lt", label: "Tom" }, { s: "rd", label: "Ride" },
];
const chordNotation = (roots, shape) => `<${[0, 1, 2, 3].map(b => shape(chordRoot(roots, b))).join(" ")}>`;
export const HARMONY = [
  { key: "pad", label: "Akkord-Fläche", code: r => `n("${chordNotation(r, x => `[${x},${x + 2},${x + 4}]`)}").scale("{K}3:{S}").s("supersaw").attack(.4).release(1.5).lpf(1600).gain(.18)` },
  { key: "stabs", label: "Akkord-Stabs", code: r => `n("${chordNotation(r, x => `[${x},${x + 2},${x + 4}]`)}").struct("~ x ~ x").scale("{K}3:{S}").s("sawtooth").decay(.2).sustain(0).lpf(2200).gain(.25)` },
  { key: "bass", label: "Bass folgt Akkorden", code: r => `n("${chordNotation(r, x => x)}").struct("x ~ ~ x ~ x ~ ~").scale("{K}1:{S}").s("sawtooth").lpf(550).lpq(5).decay(.2).sustain(.3).gain(.6)` },
  { key: "arp", label: "Arpeggio", code: r => `n("${chordNotation(r, x => `[${x} ${x + 2} ${x + 4} ${x + 7}]*2`)}").scale("{K}4:{S}").s("triangle").decay(.15).sustain(0).gain(.3).delay(.3)` },
];

export const instrument = key => INSTRUMENTS.find(i => i.key === key) ?? INSTRUMENTS[0];
export const findGenre = key => GENRES.find(g => g.key === key) ?? GENRES[0];
export const findVariant = (genre, key) => genre.variants.find(v => v.key === key) ?? genre.variants[0];
export const progression = key => PROGRESSIONS.find(p => p.key === key) ?? PROGRESSIONS[0];
const chainParams = params => Object.entries(params).map(([k, v]) => `.${k}(${JSON.stringify(v)})`).join("");

export function layerLabel(layer) {
  if (layer.kind === "track") {
    const g = findGenre(layer.genre);
    return `${g.tracks.find(t => t.key === layer.track)?.label ?? layer.track} · ${g.name}`;
  }
  if (layer.kind === "harmony") return HARMONY.find(h => h.key === layer.harmony)?.label ?? "Harmonie";
  if (layer.kind === "notes") return `Keyboard · ${instrument(layer.inst).name}`;
  return "Pads";
}

// Code einer Spur ohne Platzhalter-Ersetzung; null, wenn die Spur nichts spielt
export function layerCode(layer, s) {
  const roots = progression(s.progression).roots;
  if (layer.kind === "track") {
    const g = findGenre(layer.genre);
    // Grundthema mit den Spuren seiner Variante, Bibliotheks-Spuren in der Grundform ihres Genres
    const variant = layer.theme ? findVariant(g, layer.variant) : { tracks: {} };
    return g.tracks.some(t => t.key === layer.track) ? trackCode(g, variant, layer.track) : null;
  }
  if (layer.kind === "harmony") return HARMONY.find(h => h.key === layer.harmony)?.code(roots) ?? null;
  if (!layer.events.length) return null;
  if (layer.kind === "drums") return `s("${drumNotation(layer.events, layer.bars)}").bank("{B}")`;
  const inst = instrument(layer.inst);
  const mel = melodyNotation(layer.events, { bars: layer.bars, roots, amount: s.variation / 100, seed: layer.id });
  return `n("${mel}").scale("{K}${inst.octave}:{S}")${chainParams(inst.params)}`;
}

// Belegung je Takt des Gesamtzyklus für die Kanal-Ansicht: n = Anzahl Töne (Infinity = durchgehend), rep = Variation
export function barUsage(layer, s) {
  const amount = s.variation / 100;
  const total = cycleBars(amount);
  if (layer.kind === "track" || layer.kind === "harmony") return Array.from({ length: total }, () => ({ n: Infinity, rep: 0 }));
  const takes = layer.kind === "notes" ? takesFor(layer.events, layer.bars, amount, layer.id) : [layer.events];
  return Array.from({ length: total }, (_, c) => {
    const rep = layer.kind === "notes" ? Math.floor(c / 4) : 0;
    const from = (c % layer.bars) * STEPS;
    return { n: takes[rep].filter(e => e.step >= from && e.step < from + STEPS).length, rep };
  });
}

export function buildCode(s, { live = false } = {}) {
  const variant = findVariant(findGenre(s.genre), s.variant);
  const fill = code => code.replaceAll("{K}", s.key).replaceAll("{S}", variant.scale).replaceAll("{B}", variant.bank);
  const parts = s.layers.filter(l => !l.mute).map(l => {
    const code = layerCode(l, s);
    return code && `  ${fill(code)}${l.gain !== 100 ? `.postgain(${(l.gain / 100).toFixed(2)})` : ""}`;
  }).filter(Boolean);
  if (!parts.length) return "silence";
  const fx = live ? [".ply(ref(() => grooveFx.ply()))", ".withValue(v => grooveFx.apply(v))"] : displayFx(s);
  return `setcpm(${s.bpm}/4)\n\nstack(\n${parts.join(",\n")}\n)\n  ${[...fx, ".analyze(1)"].join("\n  ")}`;
}
