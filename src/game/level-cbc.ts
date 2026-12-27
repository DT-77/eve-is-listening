import { bytesToLatin1, latin1ToBytes, parseEscapes } from "../crypto/bytes";
import { BLOCK, pkcs7Pad, splitBlocks } from "../crypto/modes";
import { CipherDiagram, type DiagCol } from "../ui/diagram";
import { h } from "../ui/dom";
import { HexView } from "../ui/hexview";
import { type PredByte, predPaddingOk, predRole, predictCbc } from "./predict";
import { CbcCookieServer } from "./servers";
import { randomUid } from "./tiers";
import type { LevelContext } from "./types";

export function mountCbc(root: HTMLElement, ctx: LevelContext) {
  const { tier } = ctx;
  const server = new CbcCookieServer(undefined, tier.publicFormat ? "1042" : randomUid());
  let issued: Uint8Array | null = null; // IV ‖ C as the server sent it
  let plain: Uint8Array | null = null; // padded plaintext, known from the public format
  let leak: Uint8Array | null = null;
  /**
   * Offsets of "guest" in the plaintext. The same number indexes the ciphertext byte that controls it
   * in IV‖C: C[b−1] sits one block before P[b], and the IV shifts the token one block right.
   */
  let targets = new Set<number>();

  const name = h("input", { class: "text-in", placeholder: "username", spellcheck: false, autocomplete: "off", "aria-label": "username" });
  const requestBtn = h("button", { class: "btn", onclick: request }, "REQUEST");
  const tokenLabel = (i: number) => (i === 0 ? "IV" : `C${i - 1}`);
  const token = new HexView(new Uint8Array(32), {
    label: tokenLabel,
    editable: true,
    mark: (i) => (tier.marks && targets.has(i) ? "target" : undefined),
    onChange: () => {
      leak = null;
      refresh();
    },
  });
  const known = new HexView(new Uint8Array(16), { label: (i) => `P${i}`, mode: "ascii", mark: (i) => (tier.marks && targets.has(i) ? "target" : undefined) });
  const verdict = h("p", { class: "predict" });
  const transmitBtn = h("button", { class: "btn danger", onclick: transmit }, "TRANSMIT");
  const diagram = new CipherDiagram(
    "cbc",
    tier.preview
      ? "Live preview of the server's decryption. Each plaintext block = AES⁻¹(its ciphertext block) ⊕ the block to its left. Edit a C block and the P block under it turns to garbage, but the P block to its right changes exactly where you edited."
      : "Each plaintext block = AES⁻¹(its ciphertext block) ⊕ the block to its left. You'll see the plaintext once the server leaks it.",
  );
  const work = h("div", { class: "stack", hidden: true });
  const waiting = h("p", { class: "dim" }, "Request a cookie first. It will appear here as an editable hex grid.");

  function request() {
    const n = parseEscapes(name.value);
    issued = server.issue(n);
    plain = pkcs7Pad(server.plaintextFor(n));
    leak = null;
    const g = bytesToLatin1(plain).indexOf("role=guest") + 5;
    targets = new Set();
    if (g >= BLOCK) for (let k = 0; k < 5; k++) targets.add(g + k); // C[b−1] sits one block before P[b] in IV‖C
    token.set(issued);
    known.set(plain);
    work.hidden = false;
    waiting.hidden = true;
    ctx.term.line(`POST /session user=${name.value}`, "cmd");
    ctx.term.line(`← Set-Cookie: sid=<IV‖C>, ${issued.length / BLOCK - 1} ciphertext blocks (AES-128-CBC, no MAC)`, "dim");
    ctx.sound("click");
    refresh();
  }

  function prediction(): PredByte[][] | null {
    if (!issued || !plain || !tier.preview) return null;
    return predictCbc(issued, token.bytes, plain);
  }

  function refresh() {
    if (!issued || !plain) return;
    const cur = token.bytes;
    const pred = prediction();
    const leakBlocks = leak ? splitBlocks(pkcs7Pad(leak)) : null;
    const tb = splitBlocks(cur);
    const ob = splitBlocks(issued);
    const changed = (b: number) => Array.from(tb[b], (v, j) => v !== ob[b][j]);
    const cols: DiagCol[] = tb.slice(1).map((ct, i) => {
      let pt: PredByte[] | null = pred?.[i] ?? null;
      if (leakBlocks?.[i]) pt = Array.from(leakBlocks[i], (v, j) => ({ v, s: pred?.[i]?.[j]?.s === "flip" ? ("flip" as const) : ("same" as const) }));
      const junk = pred?.[i]?.some((b) => b.s === "junk");
      const flipped = pred?.[i]?.some((b) => b.s === "flip");
      return {
        ctLabel: `C${i}`,
        ct,
        ctChanged: changed(i + 1),
        ptLabel: `P${i}`,
        pt,
        tone: junk ? "bad" : flipped ? "win" : "dim",
        note: leakBlocks ? "leaked by server" : junk ? "garbage: you edited its C block" : flipped ? "bytes flipped" : pt ? "" : "unknown",
      };
    });
    diagram.update(cols, { label: "IV", bytes: tb[0], changed: changed(0) });

    verdict.hidden = !pred;
    if (pred) {
      const role = predRole(pred, ";");
      const pad = predPaddingOk(pred);
      verdict.className = "predict";
      if (pad === false) {
        verdict.textContent = "Prediction: broken padding in the last block → 500 PADDING_ERROR";
        verdict.classList.add("bad");
      } else if (role === "admin") {
        verdict.textContent = `Prediction: role=admin${pad === null ? " (padding block edited: can't tell)" : ""} → access granted`;
        verdict.classList.add("good");
      } else {
        verdict.textContent = `Prediction: role=${role ?? "?? (garbled)"} → rejected`;
        verdict.classList.add(role === null ? "bad" : "neutral");
      }
    }
  }

  function transmit() {
    if (!issued) return;
    const changed = token.el.querySelectorAll(".changed").length;
    ctx.term.line(`GET /admin  Cookie: sid=<${changed} byte(s) modified>`, "cmd");
    const v = server.validate(token.bytes);
    diagram.pulse();
    if (v.leak) {
      ctx.term.leak("P", v.leak);
      leak = v.leak;
      refresh();
    }
    ctx.term.line(v.status, v.ok ? "ok" : "err");
    if (v.ok) ctx.win({ "bytes flipped": changed });
    else ctx.penalize(10, "request rejected, rate limiter tightened");
  }

  name.addEventListener("keydown", (e) => e.key === "Enter" && request());

  // ── Recruit coach ──
  const cell = (i: number) => token.el.querySelectorAll<HTMLInputElement>("input")[i] ?? null;
  const goal = [...latin1ToBytes("admin")];
  const flipFor = (k: number) => {
    const idx = [...targets][k];
    const b = token.bytes;
    b[idx] = issued![idx] ^ "guest".charCodeAt(k) ^ goal[k];
    token.set(b, true);
    leak = null;
    refresh();
  };
  const predictedAt = (k: number) => {
    const pred = prediction();
    const idx = [...targets][k];
    return pred && idx !== undefined ? pred.flat()[idx]?.v : undefined;
  };
  const firstUnflipped = () => {
    for (let k = 0; k < 5; k++) if (predictedAt(k) !== goal[k]) return k;
    return -1;
  };
  ctx.coach([
    {
      text: "Your session cookie is <code>uid=1042;user=NAME;role=guest;exp=…</code>, encrypted with AES-CBC and <b>not signed</b>. Type a 2-letter name like <code>ab</code> and press <b>REQUEST</b>. A 2-letter name puts all of <code>;role=guest;exp=</code> into block P1.",
      target: () => (name.value.length === 2 ? requestBtn : name),
      done: () => targets.size === 5 && [...targets][0] % BLOCK <= 11 && bytesToLatin1(plain ?? new Uint8Array()).indexOf(";role=") % BLOCK <= 5,
      action: { label: "DO IT FOR ME", run: () => ((name.value = "ab"), request()) },
    },
    {
      text: "Look at the diagram. To make <b>P1</b>, the server decrypts <b>C1</b> and then XORs in <b>C0</b>, which you can edit. So change a byte of C0 and the <i>same byte</i> of P1 changes. <code>guest</code> sits at bytes 6–a of P1, so the bytes to edit are <b>C0 bytes 6–a</b> (glowing).",
      target: () => diagram.el,
      ack: true,
      done: () => firstUnflipped() !== 0,
    },
    {
      text: "Byte 6 of P1 is <code>g</code> and we want <code>a</code>. The recipe: <b>new C0[6] = old C0[6] ⊕ 'g' ⊕ 'a'</b> (the XOR scratchpad on the right can do the sum). Type the 2 hex digits into the glowing cell, or press SHOW ME.",
      target: () => cell([...targets][0]),
      done: () => predictedAt(0) === goal[0],
      action: { label: "SHOW ME", run: () => flipFor(0) },
    },
    {
      text: "See P1 change in the diagram? P0 turned to garbage, and that's fine: the server only checks the role. Now do bytes 7–a the same way: <code>u→d</code>, <code>e→m</code>, <code>s→i</code>, <code>t→n</code>.",
      target: () => {
        const k = firstUnflipped();
        return k > 0 ? cell([...targets][k]) : null;
      },
      done: () => firstUnflipped() === -1,
      action: {
        label: "DO THE REST",
        run: () => {
          for (let k = 1; k < 5; k++) flipFor(k);
        },
      },
    },
    {
      text: "The prediction reads <code>role=admin</code>. You never needed the key. <b>TRANSMIT</b> the cookie.",
      target: () => transmitBtn,
    },
  ]);

  const layoutRow = tier.publicFormat
    ? [h("p", { class: "dim" }, "Known plaintext layout (you know the format, not the key):"), known.el]
    : [h("p", { class: "dim" }, "Elite: the uid has a secret length, so you don't know where the block edges fall. Watch how the cookie's length changes with your name.")];
  work.append(
    h("p", { class: "dim" }, "Intercepted cookie. Click a byte to edit it (2 hex digits). Changed bytes glow."),
    token.el,
    ...layoutRow,
    verdict,
    diagram.el,
    h(
      "div",
      { class: "row end" },
      h("button", { class: "btn ghost", onclick: () => token.reset() }, "RESET BYTES"),
      transmitBtn,
    ),
  );

  root.append(
    h(
      "section",
      { class: "panel" },
      h("header", { class: "panel-title" }, "1 · get a session cookie"),
      h("div", { class: "row" }, name, requestBtn),
    ),
    h("section", { class: "panel" }, h("header", { class: "panel-title" }, "2 · tamper"), waiting, work),
  );
}
