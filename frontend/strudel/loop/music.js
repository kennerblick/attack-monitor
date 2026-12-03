// Musiktheorie für die Loop Machine (reine Funktionen, ohne DOM, in Node testbar).
// Tonhöhen sind Skalenstufen wie in Strudels n(...).scale(): 0 = Grundton, 7 = Oktave darüber.
// Das Keyboard spielt Stufen relativ zum aktuellen Akkord; so passt jede Taste, und eingespielte
// Melodien folgen beim Abspielen automatisch der Akkordfolge.
export const STEPS = 16; // Raster: 16tel je Takt

const SCALES = {
  major: [0, 2, 4, 5, 7, 9, 11], minor: [0, 2, 3, 5, 7, 8, 10], dorian: [0, 2, 3, 5, 7, 9, 10],
  phrygian: [0, 1, 3, 5, 7, 8, 10], lydian: [0, 2, 4, 6, 7, 9, 11],
};
const PITCH = { C: 0, D: 2, E: 4, F: 5, G: 7, A: 9, B: 11 };
const NAMES = ["C", "C#", "D", "Eb", "E", "F", "F#", "G", "Ab", "A", "Bb", "B"];

// Akkordfolgen: Grundton je Takt als Skalenstufe, ein Durchlauf = 4 Takte
export const PROGRESSIONS = [
  { key: "epic", name: "Episch", roots: [0, 5, 2, 6] },
  { key: "pop", name: "Pop", roots: [0, 4, 5, 3] },
  { key: "circle", name: "Kreisend", roots: [0, 6, 5, 6] },
  { key: "cadence", name: "Kadenz", roots: [0, 3, 4, 0] },
  { key: "drone", name: "Orgelpunkt", roots: [0, 0, 0, 0] },
];
export const defaultProgression = scale =>
  ({ major: "pop", lydian: "pop", dorian: "circle" })[scale] ?? "epic";
export const progressionLabel = p => `${p.name} · ${p.roots.map(r => r + 1).join("–")}`;

const mod7 = n => ((n % 7) + 7) % 7;
// Hohe Stufen eine Oktave tiefer legen, damit Melodien bei Akkordwechseln nicht springen
export const chordRoot = (roots, bar) => { const r = roots[mod7(bar) % roots.length]; return r >= 4 ? r - 7 : r; };
export const isChordTone = rel => [0, 2, 4].includes(mod7(rel));

// Auf betonten Schlägen (jede Viertel) auf den nächsten Akkordton ziehen, dazwischen sind Skalentöne erlaubt
export function snap(degree, root, step) {
  if (step % 4 !== 0 || isChordTone(degree - root)) return degree;
  return isChordTone(degree - 1 - root) ? degree - 1 : degree + 1;
}

export function degreeToMidi(degree, key, scale, octave) {
  const intervals = SCALES[scale] ?? SCALES.minor;
  const oct = Math.floor(degree / 7);
  return 12 * (octave + 1 + oct) + PITCH[key] + intervals[degree - oct * 7];
}
export const noteName = midi => `${NAMES[midi % 12]}${Math.floor(midi / 12) - 1}`;

// Reproduzierbarer Zufall: gleiche Aufnahme + gleicher Regler = gleiche Variation
function random(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

// Variation einer eingespielten Melodie für Wiederholung rep (0 = unverändert).
// amount 0..1: Oktavsprünge, Nachbar-Akkordtöne, leicht verschobene Töne, Auslassungen, Durchgangstöne.
export function vary(events, rep, amount, totalSteps, seed = 1) {
  if (!rep || !amount || !events.length) return events;
  const rnd = random(seed * 1009 + rep * 9176);
  const out = [];
  events.forEach((e, i) => {
    const r = rnd();
    if (i > 0 && r < amount * 0.12) return; // weglassen, die erste Note bleibt als Anker
    let k = e.k;
    if (r < amount * 0.3) k += k > 6 ? -7 : 7;
    else if (r < amount * 0.5) k += rnd() < 0.5 ? -2 : 2;
    let step = e.step;
    if (step % 4 !== 0 && rnd() < amount * 0.25) step = Math.min(totalSteps - 1, Math.max(0, step + (rnd() < 0.5 ? -1 : 1)));
    out.push({ step, k: Math.max(-7, Math.min(14, k)) });
  });
  // Durchgangstöne in größere Lücken zwischen zwei Noten
  const sorted = [...out].sort((a, b) => a.step - b.step);
  for (let i = 0; i + 1 < sorted.length; i++) {
    const [a, b] = [sorted[i], sorted[i + 1]];
    if (b.step - a.step >= 4 && rnd() < amount * 0.35) {
      out.push({ step: a.step + Math.floor((b.step - a.step) / 2), k: a.k + Math.sign(b.k - a.k || 1) });
    }
  }
  return out;
}

const token = values => !values.length ? "~" : values.length === 1 ? String(values[0]) : `[${values.join(",")}]`;
const barToken = cells => cells.every(c => !c.length) ? "~" : `[${cells.map(token).join(" ")}]`;

// Melodie-Spur → Mini-Notation über alle Takte eines Durchlaufs je Variation: "<[0 ~ 2 ~ …] […] …>".
// Takt c spielt Takt (c mod Loop-Länge) der Aufnahme über den Akkord (c mod 4) in Variation (c div 4).
// Gesamtzyklus („erweiterte Loop-Länge“): 4 Akkorde je Variation
export const variationCount = amount => (amount > 0 ? 4 : 1);
export const cycleBars = amount => 4 * variationCount(amount);
export const takesFor = (events, bars, amount, seed) =>
  Array.from({ length: variationCount(amount) }, (_, rep) => vary(events, rep, amount, bars * STEPS, seed));

export function melodyNotation(events, { bars, roots, amount, seed }) {
  const takes = takesFor(events, bars, amount, seed);
  const cycles = [];
  for (let c = 0; c < cycleBars(amount); c++) {
    const root = chordRoot(roots, c);
    const from = (c % bars) * STEPS;
    const cells = Array.from({ length: STEPS }, () => []);
    for (const e of takes[Math.floor(c / 4)]) {
      if (e.step < from || e.step >= from + STEPS) continue;
      const d = snap(root + e.k, root, e.step - from);
      if (!cells[e.step - from].includes(d)) cells[e.step - from].push(d);
    }
    cycles.push(barToken(cells));
  }
  return `<${cycles.join(" ")}>`;
}

// Drum-Spur → "<[bd ~ hh ~ …] …>", ein Eintrag je Takt der Aufnahme
export function drumNotation(events, bars) {
  const cycles = [];
  for (let b = 0; b < bars; b++) {
    const cells = Array.from({ length: STEPS }, () => []);
    for (const e of events) {
      if (e.step >= b * STEPS && e.step < (b + 1) * STEPS && !cells[e.step - b * STEPS].includes(e.s)) cells[e.step - b * STEPS].push(e.s);
    }
    cycles.push(barToken(cells));
  }
  return `<${cycles.join(" ")}>`;
}
