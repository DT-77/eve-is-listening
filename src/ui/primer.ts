import { Aes128 } from "../crypto/aes";
import { latin1ToBytes, parseEscapes, randomBytes, toHex } from "../crypto/bytes";
import { BLOCK, cbcEncrypt, ecbEncrypt, pkcs7Pad, splitBlocks } from "../crypto/modes";
import { charOf, h, hexByte } from "./dom";
import { HexView } from "./hexview";

/**
 * Briefing room: three hands-on cards that teach everything the game assumes,
 * for someone who has never heard of a block cipher. Real AES runs in card 3.
 */
export function primer(onStart: () => void, onBack: () => void): HTMLElement {
  return h(
    "main",
    { class: "primer" },
    h("button", { class: "btn ghost small", onclick: onBack }, "◂ BACK"),
    h("h1", { class: "primer-title" }, "Briefing room"),
    h(
      "p",
      { class: "primer-lede" },
      "Websites encrypt cookies and tokens so you can't read or change them. Encryption hides what a message says, but on its own it doesn't stop anyone tampering with it. Three ideas, two minutes, then you'll break real AES.",
    ),
    blocksCard(),
    xorCard(),
    modesCard(),
    h(
      "div",
      { class: "row center primer-go" },
      h("button", { class: "btn", onclick: onStart }, "START RECRUIT TRAINING ▸"),
    ),
  );
}

function card(n: number, title: string, ...body: (Node | string | null)[]) {
  return h("section", { class: "panel primer-card" }, h("header", { class: "panel-title" }, `${n} · ${title}`), ...body);
}

function para(html: string) {
  const p = h("p", {});
  p.innerHTML = html;
  return p;
}

// ── 1. blocks and padding ────────────────────────────────────────────────────
function blocksCard() {
  const input = h("input", { class: "text-in", value: "email=bob@evil.corp&uid=10&role=guest", spellcheck: false, autocomplete: "off", "aria-label": "message to split into blocks" });
  let padFrom = 0;
  const view = new HexView(new Uint8Array(16), { label: (i) => `B${i}`, mode: "ascii", mark: (i) => (i >= padFrom ? "pad" : undefined) });
  const info = h("p", { class: "dim" });
  const update = () => {
    const raw = parseEscapes(input.value);
    const padded = pkcs7Pad(raw);
    padFrom = raw.length;
    view.set(padded);
    const n = padded.length - raw.length;
    info.textContent = `${raw.length} bytes → ${padded.length / BLOCK} block(s). Padding: ${n} byte(s) of value 0x${hexByte(n)} (shown as ·).`;
  };
  input.addEventListener("input", update);
  update();
  return card(
    1,
    "a block is 16 bytes",
    para(
      "AES only ever locks exactly <b>16 bytes</b> at a time. A longer message is cut into 16-byte <b>blocks</b>. The last block is topped up with <b>padding</b>: if 5 bytes are missing, it adds five bytes of value 5. Type below and watch where the block edges fall. <b>Knowing where the edges fall is half of every attack in this game.</b>",
    ),
    input,
    view.el,
    info,
  );
}

// ── 2. XOR ───────────────────────────────────────────────────────────────────
function xorCard() {
  let a = 0x67; // 'g'
  let b = 0x06; // 'g' ^ 'a'
  const rows = h("div", { class: "bits" });
  const say = h("p", { class: "xor-say" });
  const render = () => {
    const r = a ^ b;
    const bitRow = (label: string, v: number, onFlip?: (bit: number) => void) =>
      h(
        "div",
        { class: "bit-row" },
        h("span", { class: "bit-label" }, label),
        ...Array.from({ length: 8 }, (_, k) => {
          const bit = 7 - k;
          const on = (v >> bit) & 1;
          return onFlip
            ? h("button", { class: `bit ${on ? "on" : ""}`, "aria-label": `${label} bit ${bit}: ${on}`, onclick: () => (onFlip(bit), render()) }, String(on))
            : h("span", { class: `bit ${on ? "on" : ""} out` }, String(on));
        }),
        h("span", { class: "bit-val" }, `0x${hexByte(v)}  '${charOf(v)}'`),
      );
    rows.replaceChildren(
      bitRow("A", a, (bit) => (a ^= 1 << bit)),
      bitRow("B", b, (bit) => (b ^= 1 << bit)),
      h("div", { class: "bit-rule" }),
      bitRow("A ⊕ B", r),
    );
    say.innerHTML =
      r === 0x61 && a === 0x67
        ? `<b>'g' ⊕ ('g' ⊕ 'a') = 'a'.</b> Every bit of B that is 1 flips the same bit of A. To turn any letter into another, XOR with <code>old ⊕ new</code>.`
        : `Click bits to flip them. Result: <b>'${charOf(a)}' ⊕ 0x${hexByte(b)} = '${charOf(r)}'</b>. XOR with the same B twice and you get A back.`;
  };
  render();
  return card(
    2,
    "XOR flips bits",
    para(
      "<b>XOR</b> (written ⊕) compares two bytes bit by bit: where B has a 1, A's bit flips. That's all it does, and it undoes itself. It's how CBC mode mixes blocks together, which is exactly what you'll exploit: flip a bit in the right place and the same bit flips in the decrypted message.",
    ),
    rows,
    say,
    h("button", { class: "btn ghost small", onclick: () => ((a = 0x67), (b = 0x06), render()) }, "RESET TO g → a"),
  );
}

// ── 3. ECB vs CBC, with real AES ─────────────────────────────────────────────
function modesCard() {
  const aes = new Aes128(randomBytes(16));
  const iv = randomBytes(16);
  const input = h("input", { class: "text-in", value: "attack at dawn!!attack at dawn!!retreat at noon!", spellcheck: false, autocomplete: "off", "aria-label": "message to encrypt" });
  const modeBtns = h("div", { class: "seg" });
  let mode: "ecb" | "cbc" = "ecb";
  const out = h("div", { class: "mode-out" });
  const say = h("p", {});
  const render = () => {
    const msg = latin1ToBytes(input.value.replace(/[^\x20-\x7e]/g, "?"));
    const pt = pkcs7Pad(msg);
    const ct = mode === "ecb" ? ecbEncrypt(aes, msg) : cbcEncrypt(aes, iv, msg);
    const pBlocks = splitBlocks(pt);
    const cBlocks = splitBlocks(ct);
    const seen = new Map<string, number>();
    let repeats = 0;
    out.replaceChildren(
      ...pBlocks.map((p, i) => {
        const hex = toHex(cBlocks[i]);
        if (seen.has(hex)) repeats++;
        else seen.set(hex, seen.size);
        const hue = (cBlocks[i][0] * 137 + cBlocks[i][1]) % 360;
        return h(
          "div",
          { class: "mode-row" },
          h("span", { class: "mode-pt" }, Array.from(p, charOf).join("")),
          h("span", { class: "mode-arrow" }, "→"),
          h("span", { class: "mode-ct", style: `--hue:${hue}` }, hex.slice(0, 16) + "…"),
        );
      }),
    );
    modeBtns.replaceChildren(
      h("button", { class: `btn small ${mode === "ecb" ? "" : "ghost"}`, onclick: () => ((mode = "ecb"), render()) }, "ECB"),
      h("button", { class: `btn small ${mode === "cbc" ? "" : "ghost"}`, onclick: () => ((mode = "cbc"), render()) }, "CBC"),
    );
    say.innerHTML =
      mode === "ecb"
        ? repeats
          ? `<b>ECB:</b> the same 16 bytes in always give the same 16 bytes out (same colour). An attacker can see repeats, and can <b>cut blocks out of one message and paste them into another</b>. That's level 1.`
          : `<b>ECB</b> locks each block on its own. Make two blocks identical (16 characters each) and watch their ciphertext match.`
        : `<b>CBC</b> XORs each block with the previous ciphertext block before locking it, so repeats vanish. But on the way back, the server XORs the previous ciphertext block in again, and <b>you control those bytes</b>. That's levels 2 and 3.`;
  };
  input.addEventListener("input", render);
  render();
  return card(
    3,
    "same block in, same block out",
    para("This runs real AES-128 with a random key. Each row is one 16-byte block of your message and its encrypted form."),
    input,
    modeBtns,
    out,
    say,
  );
}
