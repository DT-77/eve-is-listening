import { splitBlocks } from "../crypto/modes";
import { toHex } from "../crypto/bytes";
import { charOf, h } from "./dom";

export type LogKind = "info" | "ok" | "err" | "warn" | "dim" | "cmd";

export class Terminal {
  readonly el: HTMLElement;
  readonly #body: HTMLElement;

  constructor() {
    this.#body = h("div", { class: "term-body", role: "log", "aria-live": "polite" });
    this.el = h("section", { class: "panel term" }, h("header", { class: "panel-title" }, "wire log"), this.#body);
  }

  line(text: string, kind: LogKind = "info") {
    const stamp = new Date().toTimeString().slice(0, 8);
    this.#body.append(h("div", { class: `log ${kind}` }, h("span", { class: "stamp" }, stamp), text));
    this.#scroll();
  }

  /** Dump decrypted bytes the server leaked in its debug output, one block per row. */
  leak(label: string, bytes: Uint8Array) {
    const rows = splitBlocks(bytes).map((b, i) =>
      h(
        "div",
        { class: "leak-row" },
        h("span", { class: "leak-label" }, `${label}${i}`),
        h("span", { class: "leak-hex" }, toHex(b).replace(/(..)/g, "$1 ").trim()),
        h("span", { class: "leak-ascii" }, Array.from(b, charOf).join("")),
      ),
    );
    this.#body.append(h("div", { class: "log leak" }, ...rows));
    this.#scroll();
  }

  #scroll() {
    this.#body.scrollTop = this.#body.scrollHeight;
  }
}
