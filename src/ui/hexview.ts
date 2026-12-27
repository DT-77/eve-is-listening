import { BLOCK, splitBlocks } from "../crypto/modes";
import { charOf, h, hexByte } from "./dom";

export interface HexViewOpts {
  /** Row label for block i, e.g. i => i === 0 ? "IV" : `C${i - 1}`. */
  label: (i: number) => string;
  editable?: boolean;
  /** "ascii" shows characters instead of hex (used for known-plaintext rows). */
  mode?: "hex" | "ascii";
  onChange?: (bytes: Uint8Array) => void;
  /** Extra CSS class for a byte, e.g. to highlight the bytes you should target. */
  mark?: (index: number) => string | undefined;
}

/** A grid of 16-byte rows. Editable cells are 2-char hex inputs that flag changed bytes. */
export class HexView {
  readonly el: HTMLElement;
  #bytes: Uint8Array;
  #original: Uint8Array;
  readonly #opts: HexViewOpts;

  constructor(bytes: Uint8Array, opts: HexViewOpts) {
    this.#opts = opts;
    this.#bytes = bytes.slice();
    this.#original = bytes.slice();
    this.el = h("div", { class: `hexview ${opts.mode ?? "hex"}` });
    this.#render();
  }

  get bytes(): Uint8Array {
    return this.#bytes.slice();
  }

  /** Replace contents. Pass keepOriginal to keep diff highlighting against the old baseline. */
  set(bytes: Uint8Array, keepOriginal = false) {
    this.#bytes = bytes.slice();
    if (!keepOriginal) this.#original = bytes.slice();
    this.#render();
  }

  reset() {
    this.set(this.#original);
    this.#opts.onChange?.(this.bytes);
  }

  #render() {
    const { label, editable, mode, mark } = this.#opts;
    const header = h(
      "div",
      { class: "hex-row hex-head" },
      h("span", { class: "hex-label" }),
      ...Array.from({ length: BLOCK }, (_, i) => h("span", { class: "hex-col" }, i.toString(16))),
    );
    const rows = splitBlocks(this.#bytes).map((block, r) =>
      h(
        "div",
        { class: "hex-row" },
        h("span", { class: "hex-label" }, label(r)),
        ...Array.from(block, (v, c) => this.#cell(r * BLOCK + c, v, !!editable, mode ?? "hex", mark, `${label(r)} byte ${c.toString(16)}`)),
      ),
    );
    this.el.replaceChildren(header, ...rows);
  }

  #cell(i: number, v: number, editable: boolean, mode: "hex" | "ascii", mark: HexViewOpts["mark"], name: string) {
    const cls = ["hex-cell", mark?.(i), v !== this.#original[i] ? "changed" : ""].filter(Boolean).join(" ");
    if (!editable) {
      return h("span", { class: cls, title: `${name} = 0x${hexByte(v)}` }, mode === "ascii" ? charOf(v) : hexByte(v));
    }
    const input = h("input", {
      class: cls,
      value: hexByte(v),
      spellcheck: false,
      autocomplete: "off",
      autocapitalize: "off",
      inputMode: "text",
      "aria-label": name,
      onfocus: (e: Event) => (e.target as HTMLInputElement).select(),
    });
    // Typing fills one byte and moves on. Pasting a longer hex string ("564caad8f3",
    // "56 4c aa", "0x56") fills this byte and the ones after it.
    input.addEventListener("mouseup", (e) => e.preventDefault()); // keep the focus-selection
    input.addEventListener("input", (e) => {
      const typed = (e as InputEvent).data;
      if (typed && typed.length === 1 && input.value.length > 2) {
        input.value = typed; // one keystroke into a full cell starts a new byte
      }
      const val = input.value.replace(/0x/gi, "").replace(/[\s,:]/g, "");
      if (/[^0-9a-f]/i.test(val)) {
        input.classList.add("bad");
        return;
      }
      input.classList.remove("bad");
      if (val.length < 2) return; // wait for the second digit
      const inputs = this.el.querySelectorAll<HTMLInputElement>("input");
      const pairs = val.match(/[0-9a-f]{2}/gi) ?? [];
      let k = 0;
      for (; k < pairs.length && i + k < this.#bytes.length; k++) {
        const idx = i + k;
        this.#bytes[idx] = parseInt(pairs[k], 16);
        inputs[idx].value = hexByte(this.#bytes[idx]);
        inputs[idx].classList.remove("bad");
        inputs[idx].classList.toggle("changed", this.#bytes[idx] !== this.#original[idx]);
      }
      this.#opts.onChange?.(this.bytes);
      (inputs[i + k] ?? inputs[i + k - 1])?.focus();
    });
    input.addEventListener("blur", () => {
      input.value = hexByte(this.#bytes[i]);
      input.classList.remove("bad");
    });
    return input;
  }
}
