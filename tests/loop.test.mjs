// Tests der Loop Machine (reine Module): node --test tests/
import { test } from "node:test";
import assert from "node:assert/strict";
import { snap, chordRoot, vary, melodyNotation, drumNotation, degreeToMidi, isChordTone } from "../frontend/strudel/loop/music.js";
import { buildCode } from "../frontend/strudel/loop/layers.js";
import { cleanSession, defaultSession } from "../frontend/strudel/loop/session.js";

test("strong beats snap to chord tones, weak beats keep scale tones", () => {
  for (let d = -10; d <= 14; d++) assert.ok(isChordTone(snap(d, 0, 0) - 0), `degree ${d}`);
  assert.equal(snap(1, 0, 1), 1);
  assert.equal(snap(6, 0, 4), 7);
});

test("chord roots stay in a low register", () => {
  assert.deepEqual([0, 1, 2, 3].map(b => chordRoot([0, 5, 2, 6], b)), [0, -2, 2, -1]);
});

test("degreeToMidi follows the scale", () => {
  assert.equal(degreeToMidi(0, "A", "minor", 3), 57);
  assert.equal(degreeToMidi(2, "A", "minor", 3), 60);
  assert.equal(degreeToMidi(-1, "A", "minor", 3), 55);
  assert.equal(degreeToMidi(7, "C", "major", 4), 72);
});

test("variation is deterministic and rep 0 is the original", () => {
  const ev = [{ step: 0, k: 0 }, { step: 4, k: 2 }, { step: 10, k: 4 }];
  assert.equal(vary(ev, 0, 1, 32, 3), ev);
  assert.deepEqual(vary(ev, 2, 0.8, 32, 3), vary(ev, 2, 0.8, 32, 3));
  for (const e of vary(ev, 3, 1, 32, 5)) assert.ok(e.step >= 0 && e.step < 32 && e.k >= -7 && e.k <= 14);
});

// Oberste Ebene von "<a [b c] d>" in Einträge zerlegen
const cycles = mel => {
  const out = []; let depth = 0, cur = "";
  for (const c of mel.slice(1, -1)) {
    if (c === " " && depth === 0) { out.push(cur); cur = ""; continue; }
    depth += c === "[" ? 1 : c === "]" ? -1 : 0;
    cur += c;
  }
  return [...out, cur];
};

test("melody notation spans 4 chords per variation and follows chords", () => {
  const mel = melodyNotation([{ step: 0, k: 0 }], { bars: 1, roots: [0, 5, 2, 6], amount: 0, seed: 1 });
  const bars = cycles(mel);
  assert.equal(bars.length, 4);
  assert.deepEqual(bars.map(b => b.slice(1).split(" ")[0]), ["0", "-2", "2", "-1"]);
  assert.equal(cycles(melodyNotation([{ step: 0, k: 0 }], { bars: 2, roots: [0, 0, 0, 0], amount: 0.5, seed: 1 })).length, 16);
});

test("drum notation groups simultaneous hits", () => {
  assert.equal(drumNotation([{ step: 0, s: "bd" }, { step: 0, s: "hh" }, { step: 17, s: "sd" }], 2),
    "<[[bd,hh] ~ ~ ~ ~ ~ ~ ~ ~ ~ ~ ~ ~ ~ ~ ~] [~ sd ~ ~ ~ ~ ~ ~ ~ ~ ~ ~ ~ ~ ~ ~]>");
});

test("imported sessions drop unknown layers, code and out-of-range events", () => {
  const s = cleanSession({
    genre: "techno", key: "Z", bpm: 9999, layers: [
      { kind: "code", code: "alert(1)" },
      { kind: "track", genre: "techno", track: "kick", id: 4 },
      { kind: "notes", bars: 1, events: [{ step: 3, k: 2 }, { step: 99, k: 1 }, { step: 1, k: "x" }] },
      { kind: "drums", bars: 1, events: [{ step: 0, s: "bd" }, { step: 1, s: "evil\")" }] },
    ],
  });
  assert.equal(s.key, defaultSession().key);
  assert.equal(s.bpm, 180);
  assert.deepEqual(s.layers.map(l => l.kind), ["track", "notes", "drums"]);
  assert.deepEqual(s.layers[1].events, [{ step: 3, k: 2 }]);
  assert.deepEqual(s.layers[2].events, [{ step: 0, s: "bd" }]);
  assert.equal(new Set(s.layers.map(l => l.id)).size, 3);
});

test("buildCode stacks all unmuted layers with placeholders filled", () => {
  const s = Object.assign(defaultSession(), {
    layers: [
      { id: 1, kind: "track", genre: "techno", variant: "peak", track: "kick", theme: true, mute: false, gain: 100 },
      { id: 2, kind: "harmony", harmony: "pad", mute: false, gain: 80 },
      { id: 3, kind: "notes", inst: "piano", bars: 1, events: [{ step: 0, k: 0 }], mute: false, gain: 100 },
      { id: 4, kind: "drums", bars: 1, events: [{ step: 0, s: "bd" }], mute: true, gain: 100 },
    ],
  });
  const code = buildCode(s);
  assert.match(code, /bank\("RolandTR909"\)/);
  assert.match(code, /scale\("A3:minor"\)/);
  assert.match(code, /\.postgain\(0\.80\)/);
  assert.doesNotMatch(code, /\{[KSB]\}/);
  assert.equal((code.match(/^  [sn]\(/gm) || []).length, 3);
  assert.match(buildCode(s, { live: true }), /grooveFx\.apply/);
});

test("barUsage covers the extended cycle and marks variations", async () => {
  const { barUsage } = await import("../frontend/strudel/loop/layers.js");
  const s = Object.assign(defaultSession(), { variation: 50 });
  const notes = barUsage({ id: 1, kind: "notes", bars: 2, events: [{ step: 0, k: 0 }, { step: 1, k: 2 }] }, s);
  assert.equal(notes.length, 16);
  assert.ok(notes[0].n > 0 && notes[2].n > 0);
  assert.equal(notes[4].rep, 1);
  assert.equal(barUsage({ kind: "harmony", harmony: "pad" }, s)[7].n, Infinity);
  const drums = barUsage({ kind: "drums", bars: 1, events: [{ step: 3, s: "bd" }] }, Object.assign(s, { variation: 0 }));
  assert.deepEqual(drums.map(d => d.n), [1, 1, 1, 1]);
});
