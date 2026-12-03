// Aufnahme wie an einer Loop-Station: Aufnahme scharf schalten, sie beginnt mit dem nächsten Takt,
// läuft genau eine Loop-Länge und wird dann als Spur übernommen (oder in die gewählte Spur gemischt).
// Jeder Tastendruck klingt sofort (superdough) und wird auf 16tel gerastert gespeichert.
import { STEPS, chordRoot, snap, degreeToMidi } from "./music.js";
import { instrument } from "./layers.js";

// Pattern-Namen → superdough-Parameter (im Pattern übersetzt Strudel das selbst)
const ALIAS = { lpf: "cutoff", lpq: "resonance" };
const toSuperdough = params => Object.fromEntries(Object.entries(params).map(([k, v]) => [ALIAS[k] ?? k, v]));

export function createRecorder({ state, scheduler, onCommit, onChange }) {
  let rec = null; // { start, bars, notes: [], drums: [], target }

  const now = () => (scheduler()?.started ? scheduler().now() : null);
  const volume = () => (state.macro.volume / 100) * 0.8;
  // superdough erwartet eine absolute AudioContext-Zeit; ein Hauch Vorlauf vermeidet "in the past"
  const sound = (value, duration) => window.strudel.superdough(value, window.getAudioContext().currentTime + 0.01, duration);

  // Stufe für Taste k: relativ zum Akkord des aktuellen Takts, auf betonten Schlägen auf Akkordtöne gezogen
  function degreeFor(k, t) {
    const roots = state.roots();
    const bar = t == null ? 0 : Math.floor(t);
    const root = chordRoot(roots, bar);
    const step = t == null ? 1 : Math.round((t - bar) * STEPS) % STEPS;
    return snap(root + k, root, step);
  }

  function capture(list, entry) {
    const t = now();
    if (!rec || t == null || t < rec.start - 0.5 / STEPS) return;
    const step = Math.round((t - rec.start) * STEPS);
    if (step < rec.bars * STEPS) list.push({ ...entry, step: Math.max(0, step) });
  }

  return {
    playKey(k) {
      const inst = instrument(state.inst);
      const t = now();
      const midi = degreeToMidi(degreeFor(k, t), state.key, state.scale(), inst.octave);
      const params = toSuperdough(inst.params);
      sound({ ...params, note: midi, gain: (params.gain ?? 1) * volume() }, 0.3);
      capture(rec?.notes, { k });
    },
    playPad(s) {
      sound({ s, bank: state.bank(), gain: volume() }, 0.25);
      capture(rec?.drums, { s });
    },
    // Scharf schalten oder abbrechen; target = Spur für Overdub (sonst neue Spuren)
    toggle(target = null) {
      if (rec) { rec = null; onChange(); return; }
      const t = now();
      if (t == null) return false;
      const bars = target?.bars ?? state.loopBars;
      rec = { start: Math.ceil(t + 0.05), bars, notes: [], drums: [], target };
      onChange();
      return true;
    },
    // Aus requestAnimationFrame: Aufnahme nach Ablauf übernehmen, Zustand für die Anzeige liefern
    tick() {
      const t = now();
      if (!rec || t == null) return null;
      if (t >= rec.start + rec.bars) {
        // Wiedergabe spielt Aufnahme-Takt (Zyklus mod Loop-Länge): auf diese Lage drehen, damit es klingt wie eingespielt
        const total = rec.bars * STEPS, offset = (rec.start % rec.bars) * STEPS;
        const turn = list => list.map(e => ({ ...e, step: (e.step + offset) % total }));
        const done = { ...rec, notes: turn(rec.notes), drums: turn(rec.drums) };
        rec = null;
        onCommit(done);
        onChange();
        return null;
      }
      return t < rec.start ? { phase: "armed", beats: Math.ceil((rec.start - t) * 4) } : { phase: "recording", progress: (t - rec.start) / rec.bars };
    },
    get active() { return rec; },
  };
}
