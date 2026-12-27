import { bytesToLatin1, latin1ToBytes, randomBytes } from "../crypto/bytes";
import { NONCE, TAG, open, seal } from "../crypto/gcm";
import { h } from "./dom";
import { Phone, bytes, letters } from "./phone";

/** The first page is the whole idea in one go: say something, and see what Eve gets with and without a lock. */
export function hero(): HTMLElement {
  const key = randomBytes(16); // Ana and Ben share it, Eve doesn't have it
  const phone = new Phone("ANA", "BEN");
  const input = h("input", { class: "text-in", id: "say", value: "Meet me at the north gate", maxLength: 28, spellcheck: false, autocomplete: "off" });
  const ben = h("output", { class: "hears" });
  const eve = h("output", { class: "hears" });
  const verdict = h("p", { class: "verdict", role: "status" });
  let locked = false;
  let turn = 0;

  const lock = h("button", { class: "lock", type: "button", role: "switch", "aria-checked": "false" }, h("i", {}), h("span", {}, "Lock the message"));

  async function say() {
    const mine = ++turn;
    const text = input.value.replace(/[^\x20-\x7e]/g, "?") || "…";
    const box = seal(key, latin1ToBytes(text.replace("…", "...")));
    // The one-time number and the tag travel too. Lesson 1 shows them, here only the message itself is drawn.
    const tokens = locked ? bytes(box.slice(NONCE, box.length - TAG)) : letters(text);
    phone.hush();
    ben.textContent = eve.textContent = "";
    verdict.textContent = "";
    eve.className = `hears${locked ? " noise" : ""}`;
    const read = locked ? bytesToLatin1(open(key, box)!) : text;
    await phone.send({
      from: "left",
      tokens,
      tone: locked ? "locked" : "plain",
      onTap: (i) => mine === turn && (eve.textContent += locked ? `${tokens[i]} ` : tokens[i]),
      onArrive: (i) => mine === turn && (ben.textContent += read[i] ?? ""),
    });
    if (mine !== turn) return;
    verdict.textContent = locked ? "She still hears everything, but it's noise. Only Ben has the key." : "She hears every word. Lock the message, and send it again.";
  }

  lock.addEventListener("click", () => {
    locked = !locked;
    lock.setAttribute("aria-checked", String(locked));
    void say();
  });
  // Wait until the page stands, or the first letters run while the font is still loading.
  setTimeout(async () => {
    await document.fonts?.ready;
    if (turn === 0 && phone.el.isConnected) void say();
  }, 350);

  return h(
    "section",
    { class: "hero", "aria-label": "Try it" },
    h(
      "form",
      {
        class: "hero-ends",
        onsubmit: (e: Event) => {
          e.preventDefault();
          void say();
        },
      },
      h("div", {}, h("label", { htmlFor: "say" }, "Ana says"), input),
      h("div", { class: "ben" }, h("span", { class: "cap" }, "Ben hears"), ben),
      h("div", { class: "hero-do" }, lock, h("button", { class: "btn" }, "SEND")),
    ),
    phone.el,
    h("div", { class: "eve-pad" }, h("span", { class: "cap" }, "Eve hears"), eve, verdict),
  );
}
