import { fromHex, parseEscapes, toHex } from "../crypto/bytes";
import { charOf, h } from "./dom";

class Pending extends Error {}

/** XOR scratchpad: A ⊕ B ⊕ C, each field typed as hex or text. The player still does the thinking. */
export function xorCalc(): HTMLElement {
  let resultHex = "";
  const out = h("button", { class: "xor-out", type: "button", title: "click to copy the hex result" }, "—");
  out.addEventListener("click", async () => {
    if (!resultHex) return;
    try {
      await navigator.clipboard.writeText(resultHex);
      out.dataset.copied = "copied";
      setTimeout(() => delete out.dataset.copied, 900);
    } catch {
      /* clipboard blocked (e.g. insecure iframe): the value is still visible to copy by hand */
    }
  });
  const fields = ["A", "B", "C"].map((name) => {
    const input = h("input", { class: "xor-in", placeholder: name === "C" ? "optional" : "", spellcheck: false, autocomplete: "off", "aria-label": `XOR operand ${name}` });
    const mode = h("select", { class: "xor-mode", "aria-label": `${name} format` }, h("option", { value: "hex" }, "hex"), h("option", { value: "text" }, "text"));
    input.addEventListener("input", compute);
    mode.addEventListener("change", compute);
    return { name, input, mode, row: h("label", { class: "xor-row" }, h("span", {}, name), input, mode) };
  });

  function read(f: (typeof fields)[number]): Uint8Array | null {
    const v = f.input.value;
    if (!v) return null;
    if (f.mode.value !== "hex") return parseEscapes(v);
    const clean = v.replace(/0x/gi, "").replace(/[\s,:]/g, ""); // same formats the hex grid accepts
    if (/[^0-9a-f]/i.test(clean)) throw new Error(`${f.name}: not hex`);
    if (clean.length % 2) throw new Pending(); // mid-typing: half a byte so far
    return fromHex(clean);
  }

  function compute() {
    try {
      const vals = fields.map(read).filter((v): v is Uint8Array => v !== null);
      resultHex = "";
      if (vals.length < 2) {
        out.textContent = "—";
        out.className = "xor-out";
        return;
      }
      const len = vals[0].length;
      if (vals.some((v) => v.length !== len)) throw new Error("lengths differ");
      const r = new Uint8Array(len);
      for (const v of vals) for (let i = 0; i < len; i++) r[i] ^= v[i];
      resultHex = toHex(r);
      out.className = "xor-out ok";
      out.textContent = `${toHex(r)}   "${Array.from(r, charOf).join("")}"`;
    } catch (e) {
      if (e instanceof Pending) {
        out.className = "xor-out";
        out.textContent = "…";
        return;
      }
      out.className = "xor-out err";
      out.textContent = e instanceof Error ? e.message : "error";
    }
  }

  // Default B to text so typing "guest" just works.
  fields[1].mode.value = "text";
  fields[2].mode.value = "text";

  return h(
    "section",
    { class: "panel xor" },
    h("header", { class: "panel-title" }, "xor scratchpad"),
    ...fields.map((f) => f.row),
    out,
  );
}
