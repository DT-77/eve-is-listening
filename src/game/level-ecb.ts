import { bytesToLatin1, parseEscapes, toHex } from "../crypto/bytes";
import { BLOCK, pkcs7Pad, pkcs7Unpad, splitBlocks } from "../crypto/modes";
import { CipherDiagram, type DiagCol } from "../ui/diagram";
import { h } from "../ui/dom";
import { HexView } from "../ui/hexview";
import type { PredByte } from "./predict";
import { EcbProfileServer } from "./servers";
import { randomUid } from "./tiers";
import type { LevelContext } from "./types";

const ADMIN_BLOCK = "admin" + "\x0b".repeat(11);

export function mountEcb(root: HTMLElement, ctx: LevelContext) {
  const { tier } = ctx;
  const server = new EcbProfileServer(undefined, tier.publicFormat ? "10" : randomUid());
  // plain = what the player could work out from the public format. Never shown in Elite.
  const tokens: { email: string; blocks: Uint8Array[]; plain: Uint8Array[] }[] = [];
  const forge: { t: number; b: number }[] = [];
  let leak: Uint8Array | null = null; // last real decryption the server leaked

  // autocomplete off: never let the browser offer the visitor's real saved emails here.
  const email = h("input", { class: "text-in", placeholder: "you@corp.io   (\\x0b = raw byte)", spellcheck: false, autocomplete: "off", "aria-label": "email" });
  const requestBtn = h("button", { class: "btn", onclick: request }, "REQUEST");
  const showLayout = h("input", { type: "checkbox", id: "ecb-layout" });
  const layoutLabel = h("label", { class: "check", for: "ecb-layout" }, showLayout, " show my block layout (the format is public)");
  const layout = new HexView(new Uint8Array(16), { label: (i) => `P${i}`, mode: "ascii" });
  layout.el.hidden = true;
  const tokenList = h("div", { class: "token-list" }, h("p", { class: "dim" }, "No tokens intercepted yet."));
  const forgeLine = h("div", { class: "forge-line" });
  const verdict = h("p", { class: "predict" });
  const transmitBtn = h("button", { class: "btn danger", onclick: transmit }, "TRANSMIT");
  const diagram = new CipherDiagram(
    "ecb",
    tier.preview
      ? "How the server reads your forged token: each block is decrypted on its own, so the plaintext is just the blocks you picked, in order."
      : "Each block is decrypted on its own. You'll only see the plaintext once the server leaks it.",
  );

  const typedBlocks = () => splitBlocks(pkcs7Pad(server.plaintextFor(parseEscapes(email.value))));
  const updateLayout = () => layout.set(pkcs7Pad(server.plaintextFor(parseEscapes(email.value))));
  email.addEventListener("input", () => showLayout.checked && updateLayout());
  showLayout.addEventListener("change", () => {
    layout.el.hidden = !showLayout.checked;
    updateLayout();
  });

  const isAdminBlock = (b: Uint8Array) => bytesToLatin1(b) === ADMIN_BLOCK;
  /** Blocks of a profile that end exactly after "role=" (head of a splice), or -1. */
  const headLength = (plain: Uint8Array[]) => {
    const text = plain.map(bytesToLatin1).join("");
    const at = text.indexOf("&role=");
    return at >= 0 && (at + 6) % BLOCK === 0 ? (at + 6) / BLOCK : -1;
  };

  function request() {
    const bytes = parseEscapes(email.value);
    const ct = server.profileFor(bytes);
    tokens.push({ email: email.value, blocks: splitBlocks(ct), plain: splitBlocks(pkcs7Pad(server.plaintextFor(bytes))) });
    ctx.term.line(`GET /profile?email=${email.value}`, "cmd");
    ctx.term.line(`← token T${tokens.length - 1}: ${splitBlocks(ct).length} blocks`, "dim");
    ctx.sound("click");
    renderTokens();
  }

  function renderTokens() {
    tokenList.replaceChildren(
      ...tokens.map((t, ti) => {
        const head = headLength(t.plain);
        return h(
          "div",
          { class: "token" },
          h("div", { class: "token-head" }, h("b", {}, `T${ti}`), h("span", { class: "dim" }, ` email=${t.email || "∅"}`)),
          h(
            "div",
            { class: "chips" },
            ...t.blocks.map((b, bi) => {
              const markIt = tier.marks && (isAdminBlock(t.plain[bi]) || (head > 0 && bi < head));
              return h(
                "button",
                {
                  class: `chip${markIt ? " mark" : ""}`,
                  title: tier.publicFormat ? `${toHex(b)}\nplaintext: ${JSON.stringify(bytesToLatin1(t.plain[bi]))}` : toHex(b),
                  "data-chip": `${ti}.${bi}`,
                  onclick: () => {
                    forge.push({ t: ti, b: bi });
                    ctx.sound("click");
                    renderForge();
                  },
                },
                h("span", { class: "chip-id" }, `T${ti}·B${bi}`),
                tier.preview
                  ? h("span", { class: "chip-pt" }, bytesToLatin1(t.plain[bi]).replace(/[^\x20-\x7e]/g, "·"))
                  : h("span", { class: "chip-hex" }, toHex(b).slice(0, 8) + "…"),
              );
            }),
          ),
        );
      }),
    );
  }

  /** What the forged token decrypts to, from the public format. null if the format is hidden. */
  function predicted(): Uint8Array[] | null {
    if (!tier.preview) return null;
    return forge.map((f) => tokens[f.t].plain[f.b]);
  }

  function predictedRole(): string | null {
    const p = predicted();
    if (!p || !p.length) return null;
    const joined = new Uint8Array(p.length * BLOCK);
    p.forEach((b, i) => joined.set(b, i * BLOCK));
    let text: string;
    try {
      text = bytesToLatin1(pkcs7Unpad(joined));
    } catch {
      return "\0pad";
    }
    const m = text.split("&").map((kv) => kv.split("=")).find(([k]) => k === "role");
    return m ? m.slice(1).join("=") : "";
  }

  function renderForge() {
    leak = null;
    forgeLine.replaceChildren(
      ...(forge.length
        ? forge.map((f, i) =>
            h(
              "button",
              {
                class: "chip forged",
                title: "click to remove",
                "aria-label": `remove T${f.t}·B${f.b}`,
                onclick: () => {
                  forge.splice(i, 1);
                  renderForge();
                },
              },
              `T${f.t}·B${f.b}`,
            ),
          )
        : [h("span", { class: "dim" }, "Click blocks above to splice them here, in order.")]),
    );
    const role = predictedRole();
    verdict.hidden = !tier.preview || !forge.length;
    verdict.className = "predict";
    if (role === "\0pad") {
      verdict.textContent = "Prediction: the last block doesn't end in valid padding → 400 BAD_PADDING";
      verdict.classList.add("bad");
    } else if (role !== null) {
      verdict.textContent = role === "admin" ? "Prediction: role=admin → login accepted" : `Prediction: role=${role || "(none)"} → rejected`;
      verdict.classList.add(role === "admin" ? "good" : "bad");
    }
    drawDiagram();
  }

  function drawDiagram() {
    const pred = predicted();
    const leakBlocks = leak ? splitBlocks(pkcs7Pad(leak)) : null;
    const cols: DiagCol[] = forge.map((f, i) => {
      let pt: PredByte[] | null = null;
      const src = leakBlocks?.[i] ?? pred?.[i];
      if (src) pt = Array.from(src, (v) => ({ v, s: "same" as const }));
      return {
        ctLabel: `T${f.t}·B${f.b}`,
        ct: tokens[f.t].blocks[f.b],
        ptLabel: `P${i}`,
        pt,
        tone: src && isAdminBlock(src) ? "win" : "dim",
        note: leakBlocks ? "leaked by server" : pred ? "" : "unknown",
      };
    });
    diagram.update(cols.length ? cols : []);
    diagram.el.hidden = !cols.length;
  }

  function transmit() {
    if (!forge.length) return;
    const token = new Uint8Array(forge.length * 16);
    forge.forEach((f, i) => token.set(tokens[f.t].blocks[f.b], i * 16));
    ctx.term.line(`POST /login token=${forge.map((f) => `T${f.t}·B${f.b}`).join("|")}`, "cmd");
    const v = server.login(token);
    diagram.pulse();
    if (v.leak) {
      ctx.term.leak("P", v.leak);
      leak = v.leak;
      drawDiagram();
    }
    ctx.term.line(v.status, v.ok ? "ok" : "err");
    if (v.ok) ctx.win({ "tokens requested": tokens.length });
    else ctx.penalize(10, "login rejected, IDS flagged the session");
  }

  email.addEventListener("keydown", (e) => e.key === "Enter" && request());
  renderForge();

  const hasAdmin = () => tokens.some((t) => t.plain.some(isAdminBlock));
  const hasHead = () => tokens.some((t) => headLength(t.plain) > 0);
  const forgeReady = () => predictedRole() === "admin";
  const chip = (pred: (t: (typeof tokens)[number], bi: number) => boolean) => {
    for (let ti = tokens.length - 1; ti >= 0; ti--) {
      const bi = tokens[ti].plain.findIndex((_, b) => pred(tokens[ti], b));
      if (bi >= 0) return tokenList.querySelector(`[data-chip="${ti}.${bi}"]`);
    }
    return null;
  };
  const nextForgeChip = () => {
    // walk the recipe: head blocks of an aligned token, then the admin block
    const headT = tokens.findIndex((t) => headLength(t.plain) > 0);
    if (headT < 0) return null;
    const n = headLength(tokens[headT].plain);
    const placed = forge.length;
    if (placed < n) return tokenList.querySelector(`[data-chip="${headT}.${placed}"]`);
    return chip((t, b) => isAdminBlock(t.plain[b]));
  };
  ctx.coach([
    {
      text: "Your login token is the text <code>email=YOU&amp;uid=10&amp;role=guest</code>, cut into 16-byte blocks, each <b>locked separately</b> with AES. Tick <b>show my block layout</b> to see how your email falls into blocks.",
      target: () => layoutLabel,
      done: () => showLayout.checked || hasAdmin(),
    },
    {
      text: "Goal: an encrypted block that says <i>exactly</i> <code>admin</code> + padding. <code>email=</code> is 6 bytes, so 10 filler letters push <code>admin</code> to the start of block P1. Type <code>AAAAAAAAAAadmin</code> then 11 × <code>\\x0b</code> (the padding byte), and watch row P1.",
      target: () => email,
      done: () => hasAdmin() || isAdminBlock(typedBlocks()[1] ?? new Uint8Array()),
      action: { label: "TYPE IT FOR ME", run: () => ((email.value = "AAAAAAAAAAadmin" + "\\x0b".repeat(11)), email.dispatchEvent(new Event("input"))) },
    },
    {
      text: "Press <b>REQUEST</b>. The server encrypts it for you. Block <b>B1</b> of that token is now an encrypted <code>admin</code> block, signed by nobody and trusted by everybody.",
      target: () => requestBtn,
      done: hasAdmin,
    },
    {
      text: "Now a token where <code>role=</code> ends <i>exactly</i> at a block edge, so the next block is the role. A 13-character email does it: try <code>bob@evil.corp</code>, then <b>REQUEST</b>.",
      target: () => (email.value.length === 13 ? requestBtn : email),
      done: hasHead,
      action: { label: "TYPE IT FOR ME", run: () => ((email.value = "bob@evil.corp"), email.dispatchEvent(new Event("input"))) },
    },
    {
      text: "Splice: click the glowing blocks in order: the first two blocks of the <code>bob@evil.corp</code> token (they end in <code>role=</code>), then your <code>admin</code> block. Watch the diagram and prediction below.",
      target: nextForgeChip,
      done: forgeReady,
    },
    {
      text: "The prediction says <code>role=admin</code>. <b>TRANSMIT</b> it. The server will decrypt each block and believe every word.",
      target: () => transmitBtn,
    },
  ]);

  const layoutRow = tier.publicFormat ? [layoutLabel, layout.el] : [h("p", { class: "dim" }, "Elite: the uid's length is secret, so you'll have to find the block edges yourself.")];
  root.append(
    h(
      "section",
      { class: "panel" },
      h("header", { class: "panel-title" }, "1 · request profile tokens"),
      h("div", { class: "row" }, email, requestBtn),
      ...layoutRow,
    ),
    h("section", { class: "panel" }, h("header", { class: "panel-title" }, "2 · intercepted tokens"), tokenList),
    h(
      "section",
      { class: "panel" },
      h("header", { class: "panel-title" }, "3 · forge"),
      forgeLine,
      verdict,
      diagram.el,
      h(
        "div",
        { class: "row end" },
        h("button", { class: "btn ghost", onclick: () => { forge.length = 0; renderForge(); } }, "CLEAR"),
        transmitBtn,
      ),
    ),
  );
}
