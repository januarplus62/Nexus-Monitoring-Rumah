// NEXUS sound: two short ORIGINAL pieces synthesised live with the Web Audio API.
//   "welcome" — energetic, modern (synthwave / light future bass, 112 BPM, A minor): four-on-the-floor kick,
//               claps, hats, pumping saw chords, rolling bass and a delayed arpeggio.
//   "goodbye" — slow, sad and atmospheric (64 BPM): soft piano melody over a warm pad, long reverb.
// No audio files are downloaded or bundled (no licences involved, works offline on the LAN).
// Browsers only allow sound after a user gesture: unlock() is called on the first click/key press of the page,
// later music (e.g. at an automatic logout) then plays on the already unlocked AudioContext.

const MUTE_KEY = "nexus.music";
let ctx = null, out = null, current = null;

function audio() {
  if (ctx) return ctx;
  const AC = window.AudioContext || window.webkitAudioContext;
  if (!AC) return null;
  ctx = new AC();
  const comp = ctx.createDynamicsCompressor();
  comp.threshold.value = -16; comp.ratio.value = 4;
  out = ctx.createGain(); out.gain.value = 0.55;
  out.connect(comp).connect(ctx.destination);
  return ctx;
}

export function unlock() {
  const c = audio();
  if (c && c.state === "suspended") c.resume().catch(() => {});
}
export const muted = () => localStorage.getItem(MUTE_KEY) === "off";
export function setMuted(v) {
  localStorage.setItem(MUTE_KEY, v ? "off" : "on");
  if (v) stop(0.4);
}
export const playing = () => !!current;
export const state = () => (ctx ? ctx.state : "none");

const hz = midi => 440 * Math.pow(2, (midi - 69) / 12);

let noiseBuf = null;
function noise(c) {
  if (!noiseBuf) {
    noiseBuf = c.createBuffer(1, c.sampleRate, c.sampleRate);
    const d = noiseBuf.getChannelData(0);
    for (let i = 0; i < d.length; i++) d[i] = Math.random() * 2 - 1;
  }
  const s = c.createBufferSource(); s.buffer = noiseBuf; return s;
}

function reverb(c, seconds = 3.2, decay = 2.6) {
  const len = Math.floor(c.sampleRate * seconds), ir = c.createBuffer(2, len, c.sampleRate);
  for (let ch = 0; ch < 2; ch++) {
    const d = ir.getChannelData(ch);
    for (let i = 0; i < len; i++) d[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / len, decay);
  }
  const r = c.createConvolver(); r.buffer = ir; return r;
}

// ------------------------------------------------------------------ instruments (all schedule at time t)
function env(g, t, a, peak, d, sustain = 0) {
  g.gain.setValueAtTime(0.0001, t);
  g.gain.exponentialRampToValueAtTime(peak, t + a);
  g.gain.exponentialRampToValueAtTime(Math.max(sustain, 0.0001), t + a + d);
}
function kick(c, dest, t) {
  const o = c.createOscillator(), g = c.createGain();
  o.frequency.setValueAtTime(150, t); o.frequency.exponentialRampToValueAtTime(42, t + 0.13);
  env(g, t, 0.003, 0.95, 0.32);
  o.connect(g).connect(dest); o.start(t); o.stop(t + 0.4);
}
function clap(c, dest, t) {
  const n = noise(c), f = c.createBiquadFilter(), g = c.createGain();
  f.type = "bandpass"; f.frequency.value = 1600; f.Q.value = 0.8;
  env(g, t, 0.002, 0.5, 0.2);
  n.connect(f).connect(g).connect(dest); n.start(t); n.stop(t + 0.25);
}
function hat(c, dest, t, level = 0.12) {
  const n = noise(c), f = c.createBiquadFilter(), g = c.createGain();
  f.type = "highpass"; f.frequency.value = 7500;
  env(g, t, 0.001, level, 0.05);
  n.connect(f).connect(g).connect(dest); n.start(t); n.stop(t + 0.08);
}
function saw(c, dest, t, midi, len, level, cutoff = 900, detune = 0) {
  const o = c.createOscillator(), f = c.createBiquadFilter(), g = c.createGain();
  o.type = "sawtooth"; o.frequency.value = hz(midi); o.detune.value = detune;
  f.type = "lowpass"; f.frequency.value = cutoff; f.Q.value = 1.2;
  env(g, t, 0.01, level, len, 0.0001);
  o.connect(f).connect(g).connect(dest); o.start(t); o.stop(t + len + 0.05);
}
function pluck(c, dest, t, midi, level = 0.07) {
  const o = c.createOscillator(), g = c.createGain();
  o.type = "square"; o.frequency.value = hz(midi);
  env(g, t, 0.003, level, 0.16);
  o.connect(g).connect(dest); o.start(t); o.stop(t + 0.2);
}
function piano(c, dest, t, midi, level = 0.22, len = 2.8) {
  for (const [type, mult, lv] of [["triangle", 1, 1], ["sine", 2, 0.35], ["sine", 3, 0.1]]) {
    const o = c.createOscillator(), g = c.createGain();
    o.type = type; o.frequency.value = hz(midi) * mult;
    env(g, t, 0.006, level * lv, len);
    o.connect(g).connect(dest); o.start(t); o.stop(t + len + 0.1);
  }
}
function pad(c, dest, t, notes, len, level = 0.05) {
  for (const m of notes) for (const det of [-6, 6]) {
    const o = c.createOscillator(), f = c.createBiquadFilter(), g = c.createGain();
    o.type = "sawtooth"; o.frequency.value = hz(m); o.detune.value = det;
    f.type = "lowpass"; f.frequency.value = 900;
    g.gain.setValueAtTime(0.0001, t);
    g.gain.linearRampToValueAtTime(level, t + len * 0.35);
    g.gain.linearRampToValueAtTime(level * 0.8, t + len * 0.8);
    g.gain.linearRampToValueAtTime(0.0001, t + len + 1.2);
    o.connect(f).connect(g).connect(dest); o.start(t); o.stop(t + len + 1.3);
  }
}

// ------------------------------------------------------------------ pieces
// A piece repeats its section for the requested time (default: one pass), then plays its real ending. It is never
// cut short by closing a popup: only the mute button or the next piece (login <-> logout) replaces it.
const WELCOME = {
  bpm: 112,
  bars: 16,                                         // ≈ 34 s + ending
  // A minor: Am – F – C – G, one bar each
  chords: [[57, 60, 64], [53, 57, 60], [55, 60, 64], [55, 59, 62]],
  roots: [45, 41, 48, 43],
  bar(c, bus, t, bar, beat) {
    const ch = this.chords[bar % 4], root = this.roots[bar % 4], full = bar >= 2;
    for (let b = 0; b < 4; b++) {
      const bt = t + b * beat;
      if (full) kick(c, bus.dry, bt);
      if (full && (b === 1 || b === 3)) clap(c, bus.dry, bt);
      hat(c, bus.dry, bt + beat / 2, full ? 0.12 : 0.06);
      if (bar % this.bars === this.bars - 1 && b >= 2) for (let x = 1; x < 4; x += 2) hat(c, bus.dry, bt + x * beat / 4, 0.09);  // fill
      // future-bass pump: chords swell after every kick
      for (const m of ch) for (const det of [-9, 9]) saw(c, bus.chords, bt + 0.02, m + 12, beat * 0.85, 0.035, 2400, det);
      for (let e = 0; e < 2; e++) saw(c, bus.dry, bt + e * beat / 2, root - 12 + (e ? 12 : 0), beat / 2 * 0.9, full ? 0.16 : 0.08, 520);
    }
    const arp = [ch[0], ch[1], ch[2], ch[1] + 12, ch[2] + 12, ch[1] + 12, ch[2], ch[1]];
    if (bar >= 1) for (let s = 0; s < 16; s++) pluck(c, bus.delay, t + s * beat / 4, arp[s % 8] + 12, 0.045);
  },
  ending(c, bus, t, beat) {                          // final A minor hit that rings out
    kick(c, bus.dry, t); clap(c, bus.dry, t);
    for (const m of [57, 60, 64, 69]) for (const det of [-9, 9]) saw(c, bus.chords, t, m + 12, beat * 3, 0.05, 2000, det);
    saw(c, bus.dry, t, 33, beat * 3, 0.18, 400);
    pluck(c, bus.delay, t, 81, 0.06);
    return beat * 3 + 2.5;                            // seconds until silence
  },
};
const GOODBYE = {
  bpm: 64,
  bars: 8,                                          // ≈ 30 s + ending
  // Am – F – Dm – E (the major E chord gives the bitter-sweet pull back to A minor)
  chords: [[57, 60, 64], [53, 57, 60], [50, 53, 57], [52, 56, 59]],
  // one bar per chord: [midi note, beat, length in beats]
  melody: [[[76, 0, 1], [72, 1, 1], [71, 2, 1], [69, 3, 1]],
           [[69, 0, 1], [72, 1, 1], [77, 2, 2]],
           [[77, 0, 1], [76, 1, 1], [74, 2, 2]],
           [[71, 0, 1], [68, 1, 1], [64, 2, 2]]],
  bar(c, bus, t, bar, beat) {
    const i = bar % 4, octave = bar % 8 < 4 ? -12 : 0; // first time round an octave lower, then it rises
    pad(c, bus.wet, t, this.chords[i], beat * 4, 0.035);
    piano(c, bus.wet, t, this.chords[i][0] - 12, 0.12, beat * 4);
    for (const [m, at, dur] of this.melody[i]) piano(c, bus.wet, t + at * beat, m + octave, 0.16, beat * dur * 2.2);
  },
  ending(c, bus, t, beat) {                          // resolves home to A minor and fades into the reverb
    pad(c, bus.wet, t, [57, 60, 64], beat * 5, 0.035);
    piano(c, bus.wet, t, 45, 0.12, 7);
    for (const [m, d] of [[57, 0], [64, 0.25], [69, 0.5]]) piano(c, bus.wet, t + d, m, 0.13, 7);
    return beat * 5 + 6;
  },
};

// ------------------------------------------------------------------ player
export function play(kind, { seconds = 0 } = {}) {
  stop(1.2);                                         // another piece still playing: short cross-fade
  if (muted()) return null;
  const c = audio();
  if (!c) return null;
  const piece = kind === "goodbye" ? GOODBYE : WELCOME;
  const beat = 60 / piece.bpm, barLen = beat * 4;
  // whole sections (piece.bars) until `seconds` is reached; at least one pass
  const totalBars = Math.max(1, Math.ceil(seconds / (barLen * piece.bars))) * piece.bars;
  const master = c.createGain(); master.gain.value = 0.0001;
  master.connect(out);
  const dry = c.createGain(); dry.connect(master);
  const chords = c.createGain(); chords.gain.value = 0.9; chords.connect(master);
  const delay = c.createDelay(1); delay.delayTime.value = beat * 0.75;
  const fb = c.createGain(); fb.gain.value = 0.32;
  const dsend = c.createGain(); dsend.connect(master); dsend.connect(delay); delay.connect(fb).connect(delay); delay.connect(master);
  const rv = reverb(c, piece === GOODBYE ? 4.5 : 1.6), wet = c.createGain(), rvGain = c.createGain();
  rvGain.gain.value = piece === GOODBYE ? 0.9 : 0.25;
  wet.connect(master); wet.connect(rv); rv.connect(rvGain).connect(master);
  const bus = { dry, chords, delay: dsend, wet };

  let bar = 0, startAt = null, stopped = false, endsAt = null;
  const handle = { kind, seconds: totalBars * barLen, stop: fade => end(fade), get endsAt() { return endsAt; } };
  const tick = () => {
    if (stopped) return;
    if (startAt === null) {
      if (c.state !== "running") return;               // wait for the browser to allow sound
      startAt = c.currentTime + 0.08;
      master.gain.setValueAtTime(0.0001, c.currentTime);
      master.gain.exponentialRampToValueAtTime(piece === GOODBYE ? 0.9 : 0.8, startAt + (piece === GOODBYE ? 2.5 : 0.6));
    }
    // hidden tabs get their timers slowed down to once a minute: schedule far enough ahead to never fall silent
    const ahead = document.hidden ? 75 : 0.6;
    while (bar < totalBars && startAt + bar * barLen < c.currentTime + ahead) {
      piece.bar(c, bus, startAt + bar * barLen, bar, beat);
      bar++;
    }
    if (bar === totalBars && endsAt === null) {
      const t = startAt + bar * barLen;
      endsAt = t + piece.ending(c, bus, t, beat);
    }
    if (endsAt !== null && c.currentTime >= endsAt) finish();
  };
  const timer = setInterval(tick, 120);
  function finish() {                                 // played to the end
    stopped = true; clearInterval(timer);
    try { master.disconnect(); } catch {}
    if (current === handle) current = null;
  }
  function end(fade = 2) {                            // cut short (mute, or a new piece)
    if (stopped) return;
    stopped = true; clearInterval(timer);
    const now = c.currentTime;
    master.gain.cancelScheduledValues(now);
    master.gain.setValueAtTime(Math.max(master.gain.value, 0.0001), now);
    master.gain.exponentialRampToValueAtTime(0.0001, now + Math.max(fade, 0.05));
    setTimeout(() => { try { master.disconnect(); } catch {} }, (fade + 0.5) * 1000);
    if (current === handle) current = null;
  }
  current = handle;
  tick();
  return handle;
}

export function stop(fade = 2) {
  if (current) current.stop(fade);
}
export const remaining = () => (current && current.endsAt !== null && ctx ? Math.max(0, current.endsAt - ctx.currentTime) : null);
export const currentKind = () => (current ? current.kind : null);
export const plannedSeconds = () => (current ? current.seconds : null);
