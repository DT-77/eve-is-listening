import { fingerprint, sharedKey } from "../crypto/box";
import { bytesToLatin1, latin1ToBytes, toHex } from "../crypto/bytes";
import { type KeyPair, exchangeKeys } from "../crypto/curve25519";
import { open, seal } from "../crypto/gcm";
import { h } from "../ui/dom";
import { KeyExchangeServer } from "./servers";
import type { LevelContext } from "./types";

type Side = "hq" | "device";
interface Mine {
  name: string;
  keys: KeyPair;
}
interface Mixed {
  name: string;
  side: Side;
  mine: Mine;
  key: Uint8Array;
}

const other = (s: Side): Side => (s === "hq" ? "device" : "hq");
const NAME: Record<Side, string> = { hq: "HQ", device: "the device" };
const TAG: Record<Side, string> = { hq: "HQ", device: "DEVICE" };

export function mountMitm(root: HTMLElement, ctx: LevelContext) {
  const { tier } = ctx;
  let server = new KeyExchangeServer({ checkChars: tier.checkChars });
  const mine: Mine[] = [{ name: "MINE 1", keys: exchangeKeys() }];
  /** The key each side will receive: null = the other side's real key. */
  const give: Record<Side, Mine | null> = { hq: null, device: null };
  let mixed: Mixed[] = [];
  let mixWith: Mine = mine[0];
  let openKey: Mixed | null = null;
  let sealKey: Mixed | null = null;
  let opened = false; // HQ's order has been read
  let dead = false; // the level screen was left

  const pubOf = (s: Side) => (s === "hq" ? server.hqPublic : server.devicePublic);
  const fp = (pub: Uint8Array) => fingerprint(pub).slice(0, 8);
  const up = () => server.order !== null;

  // ── 1 · the line ──
  const wire = h("div", { class: "wire", role: "img" });
  const lanes = h("div", { class: "stack" });
  const verdict = h("p", { class: "predict" });
  const passBtn = h("button", { class: "btn danger", onclick: connect }, "PASS THEM ON");
  const redialBtn = h("button", { class: "btn ghost", onclick: redial }, "RE-DIAL");
  const prefix = h("input", { class: "text-in prefix-in", maxLength: tier.checkChars || 2, placeholder: "a7", spellcheck: false, autocomplete: "off", "aria-label": "first characters of the fingerprint" });
  const searchBtn = h("button", { class: "btn", onclick: search }, "SEARCH");
  const searchInfo = h("span", { class: "dim" });

  function lane(to: Side) {
    const from = other(to);
    const choice = (label: string, pub: Uint8Array, m: Mine | null) =>
      h(
        "button",
        {
          class: `chip${give[to] === m ? " picked" : ""}${m ? " own" : ""}`,
          "aria-pressed": String(give[to] === m),
          disabled: up(),
          onclick: () => {
            give[to] = m;
            ctx.sound("click");
            render();
          },
        },
        h("span", { class: "chip-id" }, label),
        h("span", { class: "chip-hex" }, fp(pub)),
      );
    return h(
      "div",
      { class: "lane", "data-lane": to },
      h("p", { class: "dim" }, `${from === "hq" ? "HQ sends its public key to the device." : "The device sends its public key to HQ."} You pass on:`),
      h("div", { class: "chips" }, choice(`${TAG[from]}'S REAL KEY`, pubOf(from), null), ...mine.map((m) => choice(m.name, m.keys.pub, m))),
    );
  }

  function renderWire() {
    const link = (s: Side) => {
      const you = give[s] !== null;
      const can = up() && mixed.some((k) => k.side === s && k.mine === give[s]);
      const label = !up() ? "waiting" : you ? (can ? "you hold this key" : "shared with you") : "you're locked out";
      return h("div", { class: `wire-link${up() ? (you ? " mine" : " locked") : ""}` }, h("span", {}, label));
    };
    const node = (name: string, cls = "") => h("div", { class: `wire-node ${cls}` }, name);
    wire.replaceChildren(node("HQ"), link("hq"), node("YOU", "you"), link("device"), node("DEVICE"));
    wire.setAttribute("aria-label", up() ? `HQ shares a key with ${give.hq ? "you" : "the device's real key owner"}; the device shares a key with ${give.device ? "you" : "HQ's real key owner"}` : "The line is waiting for keys");
  }

  function connect() {
    if (up()) return;
    ctx.term.line("RELAY  public key → device, public key → HQ", "cmd");
    const v = server.connect((give.hq?.keys ?? { pub: server.devicePublic }).pub, (give.device?.keys ?? { pub: server.hqPublic }).pub);
    ctx.term.line(v.status, v.ok ? "ok" : "err");
    if (v.ok) {
      ctx.term.line(`HQ → device: sealed order, ${server.order!.length} bytes (AES-128-GCM)`, "dim");
      ctx.sound("ok");
      wire.classList.add("fresh"); // both lines draw themselves once
      setTimeout(() => wire.classList.remove("fresh"), 1200);
    } else ctx.penalize(10, "they noticed the key and hung up");
    render();
  }

  function redial() {
    if (!up()) return;
    server = new KeyExchangeServer({ checkChars: tier.checkChars });
    mixed = [];
    openKey = sealKey = null;
    opened = false;
    orderIn.value = "";
    openOut.textContent = "";
    ctx.term.line("line cut. HQ and the device call again with new keys", "dim");
    ctx.penalize(5, "re-dialled");
    render();
  }

  /** Elite: make key pairs until the fingerprint starts with the wanted characters. */
  function search() {
    const want = prefix.value.trim().toLowerCase();
    if (!/^[0-9a-f]+$/.test(want)) {
      searchInfo.textContent = "Type the characters you need, 0-9 or a-f.";
      return;
    }
    searchBtn.disabled = true;
    ctx.penalize(tier.sweepCost, "key search");
    let tries = 0;
    const step = () => {
      if (dead) return;
      const until = performance.now() + 25; // short bursts, so the clock keeps running
      do {
        const keys = exchangeKeys();
        tries++;
        if (fingerprint(keys.pub).startsWith(want)) {
          mine.push({ name: `MINE ${mine.length + 1}`, keys });
          searchInfo.textContent = `Found one after ${tries} keys: ${mine[mine.length - 1].name}.`;
          searchBtn.disabled = false;
          ctx.term.line(`${mine[mine.length - 1].name}: fingerprint ${fp(keys.pub)} after ${tries} tries`, "ok");
          render();
          return;
        }
      } while (performance.now() < until);
      searchInfo.textContent = `${tries} keys tried…`;
      setTimeout(step, 0);
    };
    step();
  }

  // ── 2 · key desk ──
  const desk = h("div", { class: "stack" });
  const mixBtns: Record<Side, HTMLButtonElement> = {
    hq: h("button", { class: "btn", onclick: () => mix("hq") }, "× HQ'S KEY"),
    device: h("button", { class: "btn", onclick: () => mix("device") }, "× DEVICE'S KEY"),
  };
  function mix(side: Side) {
    if (!mixed.some((k) => k.side === side && k.mine === mixWith)) {
      mixed.push({ name: `K${mixed.length + 1}`, side, mine: mixWith, key: sharedKey(mixWith.keys.priv, pubOf(side)) });
      ctx.term.line(`${mixed[mixed.length - 1].name} = my private key (${mixWith.name}) × ${TAG[side]} public key`, "cmd");
      ctx.sound("click");
    }
    render();
  }
  const keyChips = (picked: Mixed | null, pick: (k: Mixed) => void, role: string) =>
    mixed.length
      ? mixed.map((k) =>
          h(
            "button",
            { class: `chip${picked === k ? " picked" : ""}`, "aria-pressed": String(picked === k), "data-role": role, "data-side": k.side, onclick: () => pick(k) },
            h("span", { class: "chip-id" }, k.name),
            h("span", { class: "chip-hex" }, `${k.mine.name} × ${TAG[k.side]}`),
          ),
        )
      : [h("span", { class: "dim" }, "Make a shared key on the key desk first.")];

  // ── 3 · the order ──
  const sealedOut = h("code", { class: "sealed" });
  const openChips = h("div", { class: "chips" });
  const openOut = h("p", { class: "predict", hidden: true, role: "status" });
  const orderIn = h("input", { class: "text-in", placeholder: "ORDER=…;PASS=…", spellcheck: false, autocomplete: "off", "aria-label": "order to send to the device" });
  const sealChips = h("div", { class: "chips" });
  const sendBtn = h("button", { class: "btn danger", onclick: send }, "SEAL & SEND TO DEVICE");
  const orderBox = h(
    "div",
    { class: "stack" },
    h("p", { class: "dim" }, "HQ's sealed order (AES-128-GCM). Pick a key to open it:"),
    sealedOut,
    openChips,
    openOut,
    h("p", { class: "dim" }, "Your version. Pick the key to seal it with:"),
    orderIn,
    sealChips,
    h("div", { class: "row end" }, sendBtn),
  );
  const orderWait = h("p", { class: "dim" }, "Nothing yet. HQ sends its order as soon as both sides have a key.");

  function tryOpen(k: Mixed) {
    openKey = k;
    const pt = open(k.key, server.order!);
    openOut.hidden = false;
    openOut.className = `predict ${pt ? "good" : "bad"}`;
    if (pt) {
      const s = bytesToLatin1(pt);
      openOut.textContent = `Opened: ${s}`;
      if (!opened) orderIn.value = s;
      opened = true;
      ctx.term.line(`order opened with ${k.name}: ${s}`, "ok");
      ctx.sound("ok");
    } else {
      openOut.textContent = `${k.name} doesn't fit. HQ didn't use this key.`;
      ctx.term.line(`${k.name}: tag doesn't match`, "err");
    }
    render();
  }

  function send() {
    if (!sealKey) {
      ctx.term.line("pick a key to seal the order with", "warn");
      return;
    }
    ctx.term.line(`order → device, sealed with ${sealKey.name}`, "cmd");
    const v = server.deliver(seal(sealKey.key, latin1ToBytes(orderIn.value)));
    if (v.leak) ctx.term.line(`device reads: ${bytesToLatin1(v.leak)}`, "dim");
    ctx.term.line(v.status, v.ok ? "ok" : "err");
    if (v.ok) ctx.win({ "own keys used": new Set([give.hq, give.device]).size, "shared keys made": mixed.length });
    else ctx.penalize(10, "the device refused the order");
  }

  function render() {
    renderWire();
    lanes.replaceChildren(lane("device"), lane("hq"));
    passBtn.disabled = up();
    redialBtn.disabled = !up();
    verdict.hidden = !tier.preview || up();
    if (!verdict.hidden) {
      const both = give.hq && give.device;
      verdict.className = `predict ${both ? "good" : "neutral"}`;
      const who = (s: Side) => (give[s] ? "you" : NAME[other(s)]);
      verdict.textContent = `Prediction: HQ will share a key with ${who("hq")}. The device will share a key with ${who("device")}.`;
    }
    desk.replaceChildren(
      ...(mine.length > 1
        ? [
            h("p", { class: "dim" }, "Which of your private keys?"),
            h(
              "div",
              { class: "chips" },
              ...mine.map((m) =>
                h("button", { class: `chip own${m === mixWith ? " picked" : ""}`, "aria-pressed": String(m === mixWith), onclick: () => ((mixWith = m), render()) }, h("span", { class: "chip-id" }, m.name), h("span", { class: "chip-hex" }, fp(m.keys.pub))),
              ),
            ),
          ]
        : []),
      h("p", { class: "dim" }, "Mix your private key with a public key you saw on the line. The owner of that key gets the same result, if they mixed with yours."),
      h("div", { class: "row" }, h("span", {}, `${mixWith.name} (private)`), mixBtns.hq, mixBtns.device),
    );
    if (mixed.length) desk.append(h("p", {}, "Shared keys: ", ...mixed.flatMap((k) => [h("b", {}, k.name), ` = ${k.mine.name} × ${TAG[k.side]}   `])));
    orderBox.hidden = !up();
    orderWait.hidden = up();
    if (up()) {
      sealedOut.textContent = toHex(server.order!);
      openChips.replaceChildren(...keyChips(openKey, tryOpen, "open"));
      sealChips.replaceChildren(...keyChips(sealKey, (k) => ((sealKey = k), render()), "seal"));
    } else openOut.hidden = true;
  }

  // ── Recruit coach ──
  const bothMine = () => give.hq !== null && give.device !== null;
  const has = (s: Side) => mixed.some((k) => k.side === s);
  const ready = () => /ORDER=DISARM/.test(orderIn.value);
  ctx.coach([
    {
      text: "HQ and the device swap <b>public keys</b>, mix them into a shared key, and lock every message with AES-GCM. You can't break that, and it notices every changed byte. But look at the mistake: <b>neither side checks whose key it got.</b>",
      target: () => wire,
      ack: true,
      done: () => bothMine(),
    },
    {
      text: "Every key passes through your hands. Give <b>both sides your key</b> instead of the real one, so each of them makes a shared key with you. If you already passed on a real key, press <b>RE-DIAL</b> first.",
      target: () => (up() && !bothMine() ? redialBtn : lanes),
      done: () => bothMine(),
      action: {
        label: "DO IT FOR ME",
        run: () => {
          if (up()) redial();
          give.hq = give.device = mine[0];
          render();
        },
      },
    },
    { text: "Now let the call go through. Both sides will think they are talking to each other.", target: () => passBtn, done: up },
    {
      text: "HQ's order is on the line, sealed. HQ mixed its private key with <b>your</b> public key. You get the same shared key by mixing <b>your private key with HQ's public key</b>.",
      target: () => mixBtns.hq,
      done: () => has("hq"),
    },
    { text: "Open the order with that key.", target: () => openChips, done: () => opened },
    {
      text: "You can read it. But the device uses a <b>different</b> key: the one it shares with you. Mix your private key with the <b>device's</b> public key too.",
      target: () => mixBtns.device,
      done: () => has("device"),
    },
    {
      text: "Change <code>HOLD</code> to <code>DISARM</code>. Leave the pass number alone, because the device checks it.",
      target: () => orderIn,
      done: ready,
      action: { label: "SHOW ME", run: () => (orderIn.value = orderIn.value.replace("HOLD", "DISARM")) },
    },
    {
      text: "Seal it with the key you share with the <b>device</b> and send it. To the device, it looks exactly like an order from HQ.",
      target: () => (sealKey?.side === "device" ? sendBtn : sealChips),
    },
  ]);

  render();
  root.append(
    h(
      "section",
      { class: "panel" },
      h("header", { class: "panel-title" }, "1 · the line"),
      wire,
      lanes,
      tier.checkChars
        ? h(
            "div",
            { class: "lane" },
            h("p", { class: "dim" }, "Make a key of your own whose fingerprint starts with:"),
            h("div", { class: "row" }, prefix, searchBtn, searchInfo),
          )
        : null,
      verdict,
      h("div", { class: "row end" }, redialBtn, passBtn),
    ),
    h("section", { class: "panel" }, h("header", { class: "panel-title" }, "2 · key desk"), desk),
    h("section", { class: "panel" }, h("header", { class: "panel-title" }, "3 · the order"), orderWait, orderBox),
  );
  return () => (dead = true);
}
