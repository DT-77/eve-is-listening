import { store } from "./dom";

// Tiny synthesized sound effects (no audio files). Off by default; the title screen toggles it.
const KEY = "eve.sound";
let ctx: AudioContext | null = null;
let enabled = store.get<unknown>(KEY, false) === true;

type Note = [freq: number, start: number, dur: number, type?: OscillatorType];
const SOUNDS: Record<string, Note[]> = {
  click: [[880, 0, 0.03, "square"]],
  ok: [[660, 0, 0.07], [990, 0.07, 0.1]],
  bad: [[180, 0, 0.18, "sawtooth"]],
  tick: [[1400, 0, 0.025, "square"]],
  win: [[523, 0, 0.1], [659, 0.1, 0.1], [784, 0.2, 0.1], [1046, 0.3, 0.25]],
  lose: [[220, 0, 0.25, "sawtooth"], [110, 0.25, 0.5, "sawtooth"]],
};

export const sfx = {
  get enabled() {
    return enabled;
  },
  set(on: boolean) {
    enabled = on;
    store.set(KEY, on);
    if (on) sfx.play("ok");
  },
  play(name: keyof typeof SOUNDS) {
    if (!enabled) return;
    try {
      ctx ??= new AudioContext();
      if (ctx.state === "suspended") void ctx.resume();
      const t0 = ctx.currentTime;
      for (const [freq, start, dur, type = "triangle"] of SOUNDS[name]) {
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.type = type;
        osc.frequency.value = freq;
        gain.gain.setValueAtTime(0.0001, t0 + start);
        gain.gain.exponentialRampToValueAtTime(0.08, t0 + start + 0.005);
        gain.gain.exponentialRampToValueAtTime(0.0001, t0 + start + dur);
        osc.connect(gain).connect(ctx.destination);
        osc.start(t0 + start);
        osc.stop(t0 + start + dur + 0.02);
      }
    } catch {
      /* audio unavailable: stay silent */
    }
  },
};
