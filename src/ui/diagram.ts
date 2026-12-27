import type { PredByte } from "../game/predict";
import { h, hexByte } from "./dom";

// Live picture of how the server decrypts: ciphertext blocks → AES⁻¹ → (⊕ previous block in CBC) → plaintext.
// Edited ciphertext bytes glow amber, plaintext bytes you flipped on purpose glow green, unpredictable
// garbage shows red noise. pulse() animates data flowing down the chain when a request is sent.

const SVG = "http://www.w3.org/2000/svg";
const W = 196; // column width
const H = 206;

function s<K extends keyof SVGElementTagNameMap>(tag: K, attrs: Record<string, string | number> = {}, ...kids: (Node | string)[]) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v));
  el.append(...kids);
  return el;
}

export interface DiagCol {
  ctLabel: string;
  ct: Uint8Array;
  /** Per-byte "this ciphertext byte was edited". */
  ctChanged?: boolean[];
  ptLabel: string;
  /** null = the attacker can't know this block yet. */
  pt: PredByte[] | null;
  /** Short caption under the plaintext, e.g. "junk" or "role=admin". */
  note?: string;
  tone?: "ok" | "bad" | "win" | "dim";
}

export interface DiagIv {
  label: string;
  /** Where the IV goes, e.g. "only XORed into P0". */
  note?: string;
  bytes: Uint8Array;
  changed?: boolean[];
}

const NOISE = "▓▒░#%&@$*";

export class CipherDiagram {
  readonly el: HTMLElement;
  readonly #mode: "ecb" | "cbc";
  #svg: SVGSVGElement;
  #pulseTimer = 0;

  constructor(mode: "ecb" | "cbc", caption: string) {
    this.#mode = mode;
    this.#svg = s("svg", { class: "diagram", role: "img" });
    this.el = h(
      "figure",
      { class: "diagram-wrap" },
      h("div", { class: "diagram-scroll" }, this.#svg),
      h("figcaption", { class: "dim" }, caption),
    );
  }

  update(cols: DiagCol[], iv?: DiagIv) {
    const cbc = this.#mode === "cbc";
    const n = cols.length + (cbc ? 1 : 0);
    const width = Math.max(1, n) * W;
    this.#svg.setAttribute("viewBox", `0 0 ${width} ${H}`);
    // Fill the panel, but never shrink below a readable size (scroll instead) or blow up a single block.
    this.#svg.style.width = "100%";
    this.#svg.style.minWidth = `${Math.round(width * 0.82)}px`;
    this.#svg.style.maxWidth = `${Math.round(width * 1.25)}px`;
    this.#svg.setAttribute(
      "aria-label",
      cols.map((c) => `${c.ptLabel}: ${c.pt ? c.pt.map((b) => (b.v === null ? "?" : String.fromCharCode(b.v))).join("") : "unknown"}`).join("; "),
    );
    const kids: SVGElement[] = [
      s(
        "defs",
        {},
        s("marker", { id: "arw", viewBox: "0 0 6 6", refX: 5, refY: 3, markerWidth: 6, markerHeight: 6, orient: "auto" }, s("path", { d: "M0,0 L6,3 L0,6 z", class: "arrow-head" })),
      ),
    ];

    if (cbc) {
      const cx = W / 2;
      const g = s("g", { class: "col" });
      g.append(...this.#ctCells(cx, iv?.label ?? "IV", iv?.bytes ?? new Uint8Array(16), iv?.changed));
      g.append(s("text", { x: cx, y: 76, class: "d-note" }, "no decryption:"), s("text", { x: cx, y: 90, class: "d-note" }, iv?.note ?? "only XORed into P0"));
      kids.push(g);
    }

    cols.forEach((c, k) => {
      const idx = k + (cbc ? 1 : 0);
      const cx = idx * W + W / 2;
      const delay = `${k * 0.18}s`;
      const g = s("g", { class: `col tone-${c.tone ?? "dim"}`, style: `--d:${delay}` });
      g.append(...this.#ctCells(cx, c.ctLabel, c.ct, c.ctChanged));
      g.append(s("line", { x1: cx, y1: 46, x2: cx, y2: 64, class: "flow", "marker-end": "url(#arw)" }));
      g.append(s("rect", { x: cx - 44, y: 66, width: 88, height: 24, rx: 4, class: "aes" }), s("text", { x: cx, y: 82, class: "aes-t" }, "AES⁻¹  🔑"));
      if (cbc) {
        g.append(s("line", { x1: cx, y1: 92, x2: cx, y2: 112, class: "flow", "marker-end": "url(#arw)" }));
        g.append(s("circle", { cx, cy: 124, r: 10, class: "xor" }), s("text", { x: cx, y: 128.5, class: "xor-t" }, "⊕"));
        // the previous ciphertext block (or IV) feeds this XOR
        const px = (idx - 1) * W + W / 2;
        g.append(s("path", { d: `M${px + 50},47 C${px + 110},70 ${cx - 70},118 ${cx - 12},124`, class: "flow chain", "marker-end": "url(#arw)" }));
        g.append(s("line", { x1: cx, y1: 134, x2: cx, y2: 150, class: "flow", "marker-end": "url(#arw)" }));
      } else {
        g.append(s("line", { x1: cx, y1: 92, x2: cx, y2: 150, class: "flow", "marker-end": "url(#arw)" }));
      }
      g.append(...this.#ptText(cx, c));
      kids.push(g);
    });
    this.#svg.replaceChildren(...kids);
  }

  /** Animate a request flowing down the chain; tone colours the result. */
  pulse() {
    this.#svg.classList.remove("pulse");
    void this.#svg.getBoundingClientRect();
    this.#svg.classList.add("pulse");
    clearTimeout(this.#pulseTimer);
    this.#pulseTimer = window.setTimeout(() => this.#svg.classList.remove("pulse"), 1600);
  }

  #ctCells(cx: number, label: string, bytes: Uint8Array, changed?: boolean[]): SVGElement[] {
    const cell = 10;
    const x0 = cx - (16 * cell) / 2;
    const out: SVGElement[] = [s("text", { x: cx, y: 14, class: "d-label" }, label)];
    for (let j = 0; j < 16; j++) {
      const v = bytes[j] ?? 0;
      const r = s("rect", {
        x: x0 + j * cell,
        y: 22,
        width: cell - 1.5,
        height: 22,
        rx: 1.5,
        class: changed?.[j] ? "ct-cell changed" : "ct-cell",
        // a byte's shade comes from its value, so identical blocks look identical (ECB's tell)
        style: changed?.[j] ? "" : `fill:hsl(${(v * 137) % 360} 45% ${16 + (v % 5) * 4}%)`,
      });
      r.append(s("title", {}, `${label} byte ${j.toString(16)} = 0x${hexByte(v)}`));
      out.push(r);
    }
    return out;
  }

  #ptText(cx: number, c: DiagCol): SVGElement[] {
    const t = s("text", { x: cx, y: 168, class: "pt" });
    if (!c.pt) {
      t.append(s("tspan", { class: "b-unknown" }, "? ".repeat(8).trim()));
    } else {
      c.pt.forEach((b, j) => {
        let ch: string;
        if (b.v === null) ch = b.s === "junk" ? NOISE[(j * 7 + 3) % NOISE.length] : "?";
        else ch = b.v >= 0x20 && b.v < 0x7f ? String.fromCharCode(b.v) : "·";
        t.append(s("tspan", { class: `b-${b.s}` }, ch === " " ? " " : ch));
      });
    }
    return [
      s("rect", { x: cx - 66, y: 153, width: 132, height: 22, rx: 3, class: "pt-box" }),
      t,
      s("text", { x: cx, y: 190, class: "d-label" }, c.ptLabel),
      s("text", { x: cx, y: 203, class: "d-note" }, c.note ?? ""),
    ];
  }
}
