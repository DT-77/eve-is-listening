import { h } from "./dom";
import { s, still } from "./motion";

// A tin-can telephone. Whatever one side says runs along the string, and a third can is tied to the middle: Eve's.
// The string only moves where the message is, because that's how a string telephone carries a voice.

export type Tone = "plain" | "locked" | "key" | "eve";
export interface Message {
  from: "left" | "right";
  /** What runs along the string, piece by piece: letters, or bytes. */
  tokens: string[];
  tone?: Tone;
  /** What it turns into when Eve passes something else on. */
  after?: { tokens: string[]; tone: Tone };
  /** Piece i passes Eve's knot. */
  onTap?: (i: number) => void;
  /** Piece i reaches the other can. */
  onArrive?: (i: number) => void;
}
interface Flying extends Message {
  start: number;
  speed: number; // pixels per millisecond
  gap: number;
  els: SVGElement[];
  tapped: number;
  arrived: number;
  finish: () => void;
}

const HEIGHT = 178;
const LINE = 46; // where the string leaves the cans
const SAG = 9; // Eve's can pulls it down a little

/** A can lying on its side: the open end left, the bottom with the string right. */
function can(w: number, r: number, cls: string): SVGElement {
  const e = r * 0.34;
  const side = `M${e} ${-r}H${w - e}A${e} ${r} 0 0 1 ${w - e} ${r}H${e}A${e} ${r} 0 0 1 ${e} ${-r}Z`;
  const ring = (x: number) => s("path", { d: `M${x} ${-r}A${e} ${r} 0 0 1 ${x} ${r}`, class: "can-ring" });
  const [a, b] = [e + 9, w - e - 7];
  return s(
    "g",
    { class: `can ${cls}` },
    s("path", { d: side, class: "can-tin" }),
    s("path", { d: `M${a} ${-r}H${b}A${e} ${r} 0 0 1 ${b} ${r}H${a}A${e} ${r} 0 0 0 ${a} ${-r}Z`, class: "can-label" }),
    ring(a - 4),
    ring(b + 3),
    s("ellipse", { cx: e, cy: 0, rx: e, ry: r, class: "can-open" }),
  );
}

export class Phone {
  readonly el: HTMLElement;
  readonly #svg = s("svg", { class: "phone", role: "img" }) as SVGSVGElement;
  readonly #string = s("path", { class: "string" });
  readonly #tap = s("path", { class: "string tap" });
  readonly #letters = s("g", { class: "letters" });
  readonly #names: [string, string];
  #width = 0;
  #canW = 84;
  #flying: Flying[] = [];
  #frame = 0;

  constructor(left: string, right: string) {
    this.#names = [left, right];
    this.#svg.setAttribute("aria-label", `A string telephone between ${left} and ${right}. Eve's can is tied to the string.`);
    this.el = h("div", { class: "phone-box" }, this.#svg);
    // One unit is one pixel, so the letters stay readable on a phone.
    new ResizeObserver(() => this.#layout()).observe(this.el);
  }

  /** Sends something along the string. Resolves when all of it has arrived, also in a hidden tab. */
  send(m: Message): Promise<void> {
    const n = m.tokens.length;
    return new Promise((resolve) => {
      const f: Flying = { ...m, start: performance.now(), speed: 1, gap: Math.max(12, Math.max(1, ...m.tokens.map((t) => t.length)) * 9 + 5), els: [], tapped: 0, arrived: 0, finish: () => {} };
      f.finish = () => {
        if (!this.#flying.includes(f)) return;
        this.#flying = this.#flying.filter((x) => x !== f);
        catchUp(f, n);
        f.els.forEach((e) => e.remove());
        this.#draw(performance.now());
        resolve();
      };
      this.#flying.push(f);
      if (still() || !this.#width) return f.finish();
      const way = this.#right - this.#left + (n - 1) * f.gap;
      const time = 1400 + 900 * Math.min(1, n / 30);
      f.speed = way / time;
      f.els = m.tokens.map((t) => s("text", { class: `letter ${m.tone ?? "plain"}`, visibility: "hidden" }, t));
      this.#letters.append(...f.els);
      setTimeout(f.finish, time + 60);
      if (!this.#frame) this.#frame = requestAnimationFrame(this.#tick);
    });
  }

  /** Drops whatever is on the string, without saying that it arrived. */
  hush() {
    for (const f of this.#flying) f.els.forEach((e) => e.remove());
    this.#flying = [];
    this.#draw(performance.now());
  }

  get #left() {
    return this.#canW + 2;
  }
  get #right() {
    return this.#width - this.#canW - 2;
  }

  #tick = (now: number) => {
    this.#draw(now);
    this.#frame = this.#flying.length ? requestAnimationFrame(this.#tick) : 0;
  };

  /** How far the string swings at distance d from the sender. */
  #swing(f: Flying, d: number, now: number): number {
    const t = now - f.start;
    const head = t * f.speed;
    const tail = head - (f.tokens.length - 1) * f.gap;
    const inside = Math.min(1, Math.max(0, (head + 26 - d) / 40)) * Math.min(1, Math.max(0, (d - tail + 40) / 60));
    const held = Math.min(1, d / 40) * Math.min(1, (this.#right - this.#left - d) / 40); // the cans hold it
    return 6 * inside * Math.max(0, held) * Math.sin(d * 0.085 - t * 0.021);
  }

  #y(x: number, now: number): number {
    const [a, b] = [this.#left, this.#right];
    let y = LINE + SAG * Math.sin((Math.PI * (x - a)) / (b - a));
    for (const f of this.#flying) y += this.#swing(f, f.from === "left" ? x - a : b - x, now);
    return y;
  }

  #draw(now: number) {
    if (!this.#width) return;
    const [a, b] = [this.#left, this.#right];
    const mid = this.#width / 2;
    let d = `M${a} ${this.#y(a, now).toFixed(1)}`;
    for (let x = a + 5; x < b; x += 5) d += `L${x} ${this.#y(x, now).toFixed(1)}`;
    this.#string.setAttribute("d", `${d}L${b} ${this.#y(b, now).toFixed(1)}`);

    const knot = this.#y(mid, now);
    const pull = this.#flying.reduce((sum, f) => sum + this.#swing(f, (b - a) / 2 - 8, now), 0);
    this.#tap.setAttribute("d", `M${mid} ${knot}Q${mid + pull * 1.6} ${(knot + 98) / 2} ${mid} 98`);

    for (const f of this.#flying) {
      const head = (now - f.start) * f.speed;
      f.els.forEach((el, i) => {
        const way = head - i * f.gap;
        const on = way > 0 && way < b - a;
        el.setAttribute("visibility", on ? "visible" : "hidden");
        if (way >= (b - a) / 2 && f.tapped === i) {
          f.tapped++;
          f.onTap?.(i);
          if (f.after) {
            el.textContent = f.after.tokens[i] ?? "";
            el.setAttribute("class", `letter ${f.after.tone}`);
          }
        }
        if (way >= b - a && f.arrived === i) {
          f.arrived++;
          f.onArrive?.(i);
        }
        if (!on) return;
        const x = f.from === "left" ? a + way : b - way;
        el.setAttribute("x", x.toFixed(1));
        el.setAttribute("y", (this.#y(x, now) - 11).toFixed(1));
      });
    }
  }

  #layout() {
    const w = Math.round(this.el.clientWidth);
    if (!w || w === this.#width) return;
    this.#width = w;
    this.#canW = w < 520 ? 74 : 88;
    const r = w < 520 ? 22 : 28;
    this.#svg.setAttribute("viewBox", `0 0 ${w} ${HEIGHT}`);
    this.#svg.setAttribute("height", String(HEIGHT));
    const [left, right] = this.#names;
    const name = (x: number, y: number, text: string, cls = "") => s("text", { x, y, class: `can-name ${cls}${text.length > 5 ? " long" : ""}` }, text);
    const l = can(this.#canW, r, "");
    l.setAttribute("transform", `translate(0 ${LINE})`);
    const rt = can(this.#canW, r, "");
    rt.setAttribute("transform", `translate(${w} ${LINE}) scale(-1 1)`);
    const eve = can(74, 27, "eves");
    eve.setAttribute("transform", `translate(${w / 2} 172) rotate(-90)`);
    this.#svg.replaceChildren(
      this.#string,
      this.#tap,
      l,
      rt,
      eve,
      name(this.#canW / 2 + 5, LINE + 5, left),
      name(w - this.#canW / 2 - 5, LINE + 5, right),
      name(w / 2, 138, "EVE", "red"),
      s("circle", { cx: w / 2, cy: LINE + SAG, r: 4, class: "knot" }),
      this.#letters,
    );
    this.#draw(performance.now());
  }
}

/** Tells the listeners about every piece they haven't heard of yet. */
export function catchUp(f: { tapped: number; arrived: number; onTap?: (i: number) => void; onArrive?: (i: number) => void }, n: number) {
  // Count outside the call: with "?." a missing listener would skip the counting too, and the loop would never end.
  for (; f.tapped < n; f.tapped++) f.onTap?.(f.tapped);
  for (; f.arrived < n; f.arrived++) f.onArrive?.(f.arrived);
}

/** Cuts a text into the pieces that travel. */
export const letters = (text: string) => [...text];
export const bytes = (b: Uint8Array) => [...b].map((v) => v.toString(16).padStart(2, "0"));
