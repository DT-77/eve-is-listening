import { lockFor, unlockWith } from "../crypto/box";
import { bytesToLatin1, latin1ToBytes, randomBytes, toHex } from "../crypto/bytes";
import type { Problem } from "../crypto/cert";
import { exchangeKeys, sign, signingKeys, verify, x25519 } from "../crypto/curve25519";
import { NONCE, TAG, open, seal } from "../crypto/gcm";
import { SITE, judge, makeQuiz } from "../game/cert-quiz";
import { type EveMode, runHandshake } from "../game/handshake";
import { G, P, crack, powMod } from "../game/small-dh";
import { h, store } from "./dom";
import { HexView } from "./hexview";
import { type Message, Phone, bytes, letters } from "./phone";
import { sfx } from "./sfx";

type Kid = Node | string | null;

interface Lesson {
  id: string;
  short: string;
  title: string;
  idea: string; // HTML, ours
  goals: string[];
  life: string; // HTML, ours
  /** Builds the hands-on part. Call done(i) when goal i is reached. */
  build(done: (goal: number) => void): Kid[];
}

const DONE_KEY = "eve.lessons.v1";

/** Ids of finished lessons. Storage can be edited by the player, so keep only ids that exist. */
export function lessonsDone(): Set<string> {
  const raw = store.get<unknown>(DONE_KEY, []);
  return new Set(LESSONS.map((l) => l.id).filter((id) => Array.isArray(raw) && raw.includes(id)));
}

const ascii = (s: string) => latin1ToBytes(s.replace(/[^\x20-\x7e]/g, "?"));
const note = (html: string) => {
  const p = h("p", {});
  p.innerHTML = html;
  return p;
};
const field = (label: string, value: string, max = 60) =>
  h("input", { class: "text-in", value, maxLength: max, spellcheck: false, autocomplete: "off", "aria-label": label });
const btn = (label: string, onclick: () => void, cls = "ghost") => h("button", { class: `btn small ${cls}`, onclick }, label);

/** A line that says how something ended: tone + plain text, never player HTML. */
function result() {
  const el = h("p", { class: "predict neutral", role: "status", hidden: true });
  return {
    el,
    say(tone: "good" | "bad" | "neutral", text: string) {
      el.hidden = false;
      el.className = `predict ${tone}`;
      el.textContent = text;
    },
    clear: () => void (el.hidden = true),
  };
}

/** The listener on the line: always shows what she can really see. */
function eveBox() {
  const body = h("p", {});
  return { el: h("div", { class: "eve" }, h("b", {}, "Eve, listening on the line"), body), say: (t: string) => void (body.textContent = t) };
}

const who = (name: string, ...kids: Kid[]) => h("div", { class: "who" }, h("b", {}, name), ...kids);
const short = (b: Uint8Array) => `${toHex(b).slice(0, 24)}…`;

export const LESSONS: Lesson[] = [
  // ── 1 ──────────────────────────────────────────────────────────────────────
  {
    id: "shared-key",
    short: "Shared key",
    title: "One key for both",
    idea: "Ana and Ben own the same secret key. It locks a message, and it opens it again. That is <b>symmetric encryption</b>, and AES is the best-known kind. It's quick enough for films and phone calls.",
    goals: ["Let Ben open the message", "Change one byte on the way, then let Ben try", "Send the key over the same line"],
    life: "Your Wi-Fi, your phone's storage and every HTTPS page lock their data with a shared key. The hard part is getting that key to the other person.",
    build(done) {
      const key = randomBytes(16);
      const msg = field("Ana's message", "Meet me at the north gate at 6");
      const res = result();
      const eve = eveBox();
      const phone = new Phone("ANA", "BEN");
      const view = new HexView(new Uint8Array(16), { label: (i) => `${i * 16}`, editable: true, onChange: () => (phone.hush(), res.clear()) });
      let sealed = new Uint8Array(0) as Uint8Array;
      const lock = () => {
        sealed = seal(key, ascii(msg.value));
        view.set(sealed);
        phone.hush();
        res.clear();
        eve.say(`I see ${sealed.length} bytes that look like noise. I can count them, but I can't read them.`);
      };
      const ben = async () => {
        phone.hush();
        res.say("neutral", "On its way to Ben…");
        await phone.send({ from: "left", tokens: bytes(view.bytes), tone: "locked" });
        const pt = open(key, view.bytes);
        const edited = view.bytes.some((v, i) => v !== sealed[i]);
        if (pt) {
          res.say("good", `Ben reads: ${bytesToLatin1(pt)}`);
          done(0);
        } else {
          res.say("bad", "Ben's app refuses the message: something was changed on the way.");
          if (edited) done(1);
        }
      };
      msg.addEventListener("input", lock);
      lock();
      return [
        h("p", { class: "dim" }, "Ana writes:"),
        msg,
        h("p", { class: "dim" }, "This is what travels, locked with real AES-128-GCM. Click a byte and type two characters (0-9, a-f) to change it."),
        view.el,
        phone.el,
        h(
          "div",
          { class: "row" },
          btn("SEND IT TO BEN", () => void ben(), ""),
          btn("EVE GUESSES A KEY", () => (open(randomBytes(16), view.bytes), res.say("bad", "Wrong key, nothing opens. There are 2¹²⁸ possible keys, a number with 39 digits."))),
          btn("UNDO CHANGES", () => view.reset()),
          btn("SEND THE KEY TOO", () => {
            phone.hush();
            void phone.send({ from: "left", tokens: bytes(key), tone: "key" });
            eve.say(`Thanks for the key ${short(key)} Now I can read it as well: "${bytesToLatin1(open(key, sealed)!)}"`);
            res.say("bad", "Whoever sees the key can read everything. Ana needs another way to share it.");
            done(2);
          }),
        ),
        res.el,
        eve.el,
      ];
    },
  },
  // ── 2 ──────────────────────────────────────────────────────────────────────
  {
    id: "key-pair",
    short: "Key pair",
    title: "A key to lock, a key to open",
    idea: "Ben makes two keys that belong together. He gives the <b>public key</b> to everyone, and it can only lock. He keeps the <b>private key</b>, the only one that opens. This is <b>asymmetric encryption</b>.",
    goals: ["Try to open the box with Ben's public key", "Open it with the right key", "Look inside the box"],
    life: "Public-key maths is slow and handles only small amounts of data. So it protects a fresh AES key, and AES locks the message itself. That mix is called <b>hybrid encryption</b>, and it's how nearly everything works.",
    build(done) {
      const ben = exchangeKeys();
      const eve = exchangeKeys();
      const msg = field("Ana's message", "The spare key is under the blue pot");
      const res = result();
      const parts = h("div", { class: "parts", hidden: true });
      const boxOut = h("code", { class: "sealed" });
      let box = new Uint8Array(0) as Uint8Array;
      const lock = () => {
        box = lockFor(ben.pub, ascii(msg.value));
        boxOut.textContent = toHex(box);
        res.clear();
        const n = box.length - 32 - NONCE - TAG;
        const part = (cls: string, size: number, label: string) => h("div", { class: `part ${cls}` }, h("b", {}, `${size} bytes`), h("span", {}, label));
        parts.replaceChildren(
          part("p1", 32, "Ana's one-time public key. Ben mixes it with his private key and gets the AES key."),
          part("p2", NONCE, "A random number, used once"),
          part("p3", n, "The message, locked with AES"),
          part("p4", TAG, "A tag that notices changes"),
        );
      };
      msg.addEventListener("input", lock);
      lock();
      const attempt = (name: string, keys: { priv: Uint8Array; pub: Uint8Array }, goal: number | null) => {
        const pt = unlockWith(keys, box);
        if (pt) res.say("good", `${name} opens it: ${bytesToLatin1(pt)}`);
        else res.say("bad", `${name} doesn't open it.`);
        if (goal !== null) done(goal);
      };
      return [
        who("Ben's public key, for everyone", h("code", {}, short(ben.pub))),
        h("p", { class: "dim" }, "Ana locks a message with it:"),
        msg,
        boxOut,
        h("p", { class: "dim" }, "Which key opens the box?"),
        h(
          "div",
          { class: "row" },
          btn("BEN'S PUBLIC KEY", () => attempt("Ben's public key", { priv: ben.pub, pub: ben.pub }, 0)),
          btn("EVE'S PRIVATE KEY", () => attempt("Eve's private key", eve, null)),
          btn("BEN'S PRIVATE KEY", () => attempt("Ben's private key", ben, 1)),
          btn("LOOK INSIDE THE BOX", () => ((parts.hidden = false), done(2))),
        ),
        res.el,
        parts,
      ];
    },
  },
  // ── 3 ──────────────────────────────────────────────────────────────────────
  {
    id: "key-swap",
    short: "Key swap",
    title: "Agree on a secret in public",
    idea: `Ana and Ben can make a shared key while Eve hears every word. Each picks a secret number and sends only <code>${G}<sup>secret</sup> mod ${P}</code>, the remainder after dividing by ${P}. Then each raises the number they <i>received</i> to their own secret. Both end up with the same result.`,
    goals: ["Move both secrets and watch the results stay equal", "Let Eve try every secret", "Switch to real size"],
    life: "This is <b>Diffie–Hellman</b>. Browsers do it for each new connection and throw the secrets away, so a key stolen later doesn't open old recordings. A large quantum computer could break it one day, so many browsers already add a second method, ML-KEM.",
    build(done) {
      const slider = (name: string, v: number) => h("input", { type: "range", min: "2", max: "1000", value: String(v), class: "slider", "aria-label": `${name}'s secret number` });
      const a = slider("Ana", 347);
      const b = slider("Ben", 612);
      const moved = new Set<string>();
      const phone = new Phone("ANA", "BEN");
      const outA = h("div", {});
      const outB = h("div", {});
      const eve = eveBox();
      const big = h("div", { class: "stack", hidden: true });
      const line = (label: string, v: string, cls = "") => h("p", { class: `dh ${cls}` }, h("span", { class: "dim" }, label), h("b", {}, v));
      const render = () => {
        const [x, y] = [Number(a.value), Number(b.value)];
        const [pa, pb] = [powMod(G, x), powMod(G, y)];
        outA.replaceChildren(line("secret, stays with Ana", String(x)), line("sends", String(pa)), line(`${pb} to the power ${x}, mod ${P}`, String(powMod(pb, x)), "same"));
        outB.replaceChildren(line("secret, stays with Ben", String(y)), line("sends", String(pb)), line(`${pa} to the power ${y}, mod ${P}`, String(powMod(pa, y)), "same"));
        eve.say(`I heard ${G}, ${P}, ${pa} and ${pb}. The shared number was never sent.`);
      };
      for (const [name, el] of [["a", a], ["b", b]] as const) {
        el.addEventListener("input", () => {
          moved.add(name);
          render();
          if (moved.size === 2) done(0);
        });
        // Let go of the slider, and both numbers cross on the string.
        el.addEventListener("change", () => {
          phone.hush();
          void phone.send({ from: "left", tokens: letters(String(powMod(G, Number(a.value)))), tone: "key" });
          void phone.send({ from: "right", tokens: letters(String(powMod(G, Number(b.value)))), tone: "key" });
        });
      }
      render();
      return [
        h("div", { class: "pair" }, who("Ana", a, outA), who("Ben", b, outB)),
        phone.el,
        eve.el,
        h(
          "div",
          { class: "row" },
          btn("LET EVE TRY EVERY SECRET", () => {
            const pa = powMod(G, Number(a.value));
            const { secret, tries } = crack(pa);
            eve.say(`Found it after ${tries} tries: Ana's secret is ${secret}. So the shared number is ${powMod(powMod(G, Number(b.value)), secret)}. Small numbers are no protection.`);
            done(1);
          }),
          btn("REAL SIZE", () => {
            const [ka, kb] = [exchangeKeys(), exchangeKeys()];
            big.hidden = false;
            big.replaceChildren(
              note("The same idea with <b>X25519</b>, the kind of numbers your browser uses:"),
              h("p", { class: "dh" }, h("span", { class: "dim" }, "Ana sends"), h("code", { class: "sealed" }, toHex(ka.pub))),
              h("p", { class: "dh" }, h("span", { class: "dim" }, "Ben sends"), h("code", { class: "sealed" }, toHex(kb.pub))),
              h("p", { class: "dh" }, h("span", { class: "dim" }, "Ana gets"), h("code", { class: "sealed same" }, toHex(x25519(ka.priv, kb.pub)))),
              h("p", { class: "dh" }, h("span", { class: "dim" }, "Ben gets"), h("code", { class: "sealed same" }, toHex(x25519(kb.priv, ka.pub)))),
              h("p", { class: "dim" }, "The best known way to break one needs about 2¹²⁶ steps. All computers on Earth together wouldn't finish."),
            );
            done(2);
          }),
        ),
        big,
      ];
    },
  },
  // ── 4 ──────────────────────────────────────────────────────────────────────
  {
    id: "signature",
    short: "Signature",
    title: "Prove who wrote it",
    idea: "Now Ana uses her own pair the other way round. Her <b>private key signs</b> a message, and anyone can check it with her <b>public key</b>. A signature hides nothing. It shows that Ana wrote it and that nobody changed it.",
    goals: ["Change what Ben receives", "Let Eve sign her own version"],
    life: "App updates, e-passports and website certificates all carry signatures. Encryption answers \"who can read this?\". A signature answers \"who wrote this?\".",
    build(done) {
      const ana = signingKeys();
      const eve = signingKeys();
      const original = "Pay Ben 20 dollars";
      const got = field("the message Ben receives", original);
      const res = result();
      const sigOut = h("code", { class: "sealed" });
      let sig = sign(ana, ascii(original));
      let byEve = false;
      const check = () => {
        sigOut.textContent = toHex(sig);
        const ok = verify(ana.pub, ascii(got.value), sig);
        if (ok) res.say("good", "Fits Ana's public key. Ana wrote exactly this.");
        else if (byEve) res.say("bad", "Doesn't fit Ana's public key. Eve's signature is fine, but it's Eve's.");
        else res.say("bad", "Doesn't fit. The message isn't the one Ana signed.");
        return ok;
      };
      got.addEventListener("input", () => {
        if (byEve) sig = sign(eve, ascii(got.value)); // Eve can sign whatever she likes, with her own key
        if (!check() && !byEve) done(0);
      });
      check();
      return [
        who("Ana signed and sent", h("p", {}, `"${original}"`)),
        h("p", { class: "dim" }, "You are on the line. Change what Ben receives:"),
        got,
        h("p", { class: "dim" }, "The signature that comes with it (Ed25519, 64 bytes):"),
        sigOut,
        h("p", { class: "dim" }, "Ben checks it with Ana's public key:"),
        res.el,
        h(
          "div",
          { class: "row" },
          btn("LET EVE SIGN IT INSTEAD", () => {
            byEve = true;
            if (got.value === original) got.value = "Pay Eve 900 dollars";
            sig = sign(eve, ascii(got.value));
            check();
            done(1);
          }),
          btn("START OVER", () => {
            byEve = false;
            got.value = original;
            sig = sign(ana, ascii(original));
            check();
          }),
        ),
      ];
    },
  },
  // ── 5 ──────────────────────────────────────────────────────────────────────
  {
    id: "certificate",
    short: "Certificate",
    title: "Whose key is this?",
    idea: `A public key is only a number. Anyone could say "this is your bank's key". A <b>certificate</b> ties a key to a website name, and a company your browser already trusts signs it. That company is a <b>certificate authority</b>. Now you are the browser, and you want to open <code>${SITE}</code>.`,
    goals: ["Judge all five certificates correctly"],
    life: "Browsers do this in milliseconds. New website certificates may last 200 days at most since March 2026, 100 days from March 2027 and 47 days from March 2029, so a stolen key is useful for less time.",
    build(done) {
      const stage = h("div", { class: "stack" });
      const start = () => {
        const quiz = makeQuiz();
        let i = 0;
        let right = 0;
        const date = (ms: number) => new Date(ms).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });
        const show = () => {
          if (i >= quiz.cards.length) {
            const all = right === quiz.cards.length;
            const end = result();
            end.say(all ? "good" : "neutral", all ? "Five out of five. That's what your browser checks for every page." : `${right} out of 5. One bad certificate is enough for Eve, so try again.`);
            stage.replaceChildren(end.el, h("div", { class: "row" }, btn(all ? "PLAY AGAIN" : "TRY AGAIN", start, all ? "ghost" : "")));
            if (all) done(0);
            return;
          }
          const { cert, problem, why } = quiz.cards[i];
          const res = result();
          const row = (k: string, v: string) => h("div", { class: "cert-row" }, h("span", { class: "dim" }, k), h("span", {}, v));
          const actions = h("div", { class: "row" });
          const answer = (trust: boolean) => {
            const ok = trust === (problem === null);
            if (ok) right++;
            sfx.play(ok ? "ok" : "bad");
            res.say(ok ? "good" : "bad", `${ok ? "Right." : "Not quite."} ${why}`);
            i++;
            actions.replaceChildren(btn(i < quiz.cards.length ? "NEXT CERTIFICATE ▸" : "SEE THE RESULT ▸", show, ""));
          };
          actions.append(
            btn("CHECK THE SIGNATURE", () => {
              const p: Problem[] = judge(quiz, cert);
              if (p.includes("issuer")) res.say("neutral", `Can't check it: the browser has no key for "${cert.issuer}".`);
              else if (p.includes("signature")) res.say("bad", `Doesn't fit the key of ${cert.issuer}. Something in here was changed.`);
              else res.say("neutral", `Fits: ${cert.issuer} signed exactly this.`);
            }),
            btn("TRUST IT", () => answer(true), ""),
            btn("REFUSE IT", () => answer(false), "danger"),
          );
          stage.replaceChildren(
            h("p", { class: "dim" }, `Certificate ${i + 1} of ${quiz.cards.length} · today is ${date(quiz.now)} · your browser trusts ${[...quiz.roots.keys()].join(" and ")}`),
            h("div", { class: "cert" }, row("Website", cert.site), row("Public key", short(cert.pub)), row("Valid from", date(cert.from)), row("Valid until", date(cert.until)), row("Signed by", cert.issuer)),
            actions,
            res.el,
          );
        };
        show();
      };
      start();
      return [stage];
    },
  },
  // ── 6 ──────────────────────────────────────────────────────────────────────
  {
    id: "https",
    short: "HTTPS",
    title: "All of it together",
    idea: "The <b>s</b> in https stands for all five ideas at once: a key swap, a certificate, a signature, and then AES for the data. This is <b>TLS</b>. Pick what Eve does, then step through a connection to <code>shop.example</code>.",
    goals: ["Eve just listens", "Eve swaps the keys and shows her own certificate", "Eve swaps the keys and copies the real certificate"],
    life: "This is TLS 1.3 made shorter. The real one (RFC 9846) also agrees on settings, makes several keys and has both sides confirm everything they said.",
    build(done) {
      const modes: [EveMode, string][] = [
        ["listens", "JUST LISTENS"],
        ["own-cert", "SWAPS KEYS, OWN CERTIFICATE"],
        ["copied-cert", "SWAPS KEYS, COPIED CERTIFICATE"],
      ];
      let mode = 0;
      const pick = h("div", { class: "seg wrap", role: "group", "aria-label": "what Eve does" });
      const list = h("ol", { class: "steps" });
      const nextBtn = h("button", { class: "btn" }, "NEXT STEP ▸");
      const phone = new Phone("BROWSER", "SHOP");
      let steps: { dir: string; what: string; eve: string; tone?: "good" | "bad"; fly?: Message }[] = [];
      let shown = 0;
      const start = () => {
        const r = runHandshake(modes[mode][0]);
        const swap = modes[mode][0] !== "listens";
        const hello = (b: Uint8Array) => ["hello", ...bytes(b.slice(0, 5))];
        const noise = (b: Uint8Array) => bytes(b.slice(NONCE, NONCE + 14));
        const eves = swap ? r.gotPub : null;
        steps = [
          { dir: "browser → shop", what: `Hello. Here is my one-time public key: ${short(r.browserPub)}`, eve: swap ? "I keep it and send my own key to the shop." : "I can read this.", fly: { from: "left", tokens: hello(r.browserPub), tone: "key", after: eves ? { tokens: hello(eves), tone: "eve" } : undefined } },
          { dir: "shop → browser", what: `Hello. Here is mine: ${short(r.gotPub)}`, eve: swap ? "That's my key. The shop's real one stayed with me." : "I can read this too, but two public keys don't give me the shared key.", fly: { from: "right", tokens: hello(r.sitePub), tone: "key", after: eves ? { tokens: hello(eves), tone: "eve" } : undefined } },
          { dir: "both sides", what: "Mix the keys (lesson 3). From here on, everything is locked with AES.", eve: swap ? "The browser shares a key with me. The shop does too." : "From now on I only see noise." },
          {
            dir: "shop → browser",
            what: `My certificate for ${r.cert.site}, signed by ${r.cert.issuer}, and my signature over both one-time keys.`,
            eve: !swap ? "Noise." : modes[mode][0] === "own-cert" ? "I wrote this certificate and signed it myself." : "I copied the shop's real certificate and its signature.",
            fly: { from: "right", tokens: noise(seal(randomBytes(16), ascii(`certificate of ${r.cert.site}`))), tone: swap ? "eve" : "locked" },
          },
          r.accepted
            ? { dir: "browser checks", what: "Name, dates and signer are right, and the signature fits the keys I saw. This is the shop.", eve: "Noise.", tone: "good" }
            : r.certProblems.length
              ? { dir: "browser checks", what: `I don't know "${r.cert.issuer}". Anyone can write a certificate. I stop here.`, eve: "It hung up.", tone: "bad" }
              : { dir: "browser checks", what: "The certificate is real. But the shop signed other keys than the ones I saw, so somebody is in between. I stop here.", eve: "I can copy the certificate, but I can't sign with the shop's private key.", tone: "bad" },
          r.sealed
            ? { dir: "browser → shop", what: `${r.request}   travels as ${short(r.sealed)}`, eve: r.eveReads ?? "Noise. I don't get the card number.", tone: "good", fly: { from: "left", tokens: noise(r.sealed), tone: "locked" } }
            : { dir: "browser", what: "Shows a warning page. The card number never left the computer.", eve: "I got nothing.", tone: "good" },
        ];
        shown = 0;
        list.replaceChildren();
        nextBtn.hidden = false;
        pick.replaceChildren(
          ...modes.map(([, label], i) => h("button", { class: `btn small ${i === mode ? "" : "ghost"}`, "aria-pressed": String(i === mode), onclick: () => ((mode = i), start()) }, label)),
        );
        advance();
      };
      const advance = () => {
        const s = steps[shown++];
        phone.hush();
        if (s.fly) void phone.send(s.fly);
        list.append(h("li", { class: s.tone ?? "" }, h("b", {}, s.dir), h("p", {}, s.what), h("p", { class: "eve-says" }, h("span", {}, "Eve: "), s.eve)));
        if (shown === steps.length) {
          nextBtn.hidden = true;
          done(mode);
        }
      };
      nextBtn.addEventListener("click", advance);
      start();
      return [h("p", { class: "dim" }, "What does Eve do?"), pick, phone.el, list, h("div", { class: "row" }, nextBtn)];
    },
  },
];

/** Encryption 101: six short lessons, one on screen at a time. */
export function lessons(onBack: () => void, onPlay: () => void): HTMLElement {
  const stage = h("div", {});
  const nav = h("nav", { class: "lesson-nav", "aria-label": "lessons" });
  const finished = lessonsDone();
  let at = Math.max(0, LESSONS.findIndex((l) => !finished.has(l.id)));

  const renderNav = () =>
    nav.replaceChildren(
      ...LESSONS.map((l, i) =>
        h("button", { class: `lesson-tab${i === at ? " on" : ""}${finished.has(l.id) ? " done" : ""}`, "aria-current": i === at ? "step" : null, onclick: () => go(i) }, `${finished.has(l.id) ? "✓" : i + 1} ${l.short}`),
      ),
    );

  function go(i: number) {
    at = i;
    show();
    const top = nav.getBoundingClientRect().top;
    if (top < 0) window.scrollBy(0, top - 12);
  }

  function show() {
    const l = LESSONS[at];
    const reached = new Set<number>();
    const goals = l.goals.map((g) => h("li", {}, g));
    const last = at === LESSONS.length - 1;
    const body = l.build((g) => {
      if (reached.has(g)) return;
      reached.add(g);
      goals[g].classList.add("done");
      if (reached.size === goals.length && !finished.has(l.id)) {
        finished.add(l.id);
        store.set(DONE_KEY, [...finished]);
        sfx.play("ok");
        renderNav();
      }
    });
    renderNav();
    stage.replaceChildren(
      h(
        "section",
        { class: "panel lesson-card" },
        h("header", { class: "panel-title" }, `lesson ${at + 1} of ${LESSONS.length}`),
        h("h2", {}, l.title),
        note(l.idea),
        h("div", { class: "try" }, h("b", {}, "Try this"), h("ul", { class: "goals" }, ...goals)),
        h("div", { class: "bench" }, ...body),
        h("div", { class: "life" }, h("b", {}, "In real life"), note(l.life)),
      ),
      h(
        "div",
        { class: "row lesson-foot" },
        at > 0 ? h("button", { class: "btn ghost", onclick: () => go(at - 1) }, "◂ PREVIOUS") : h("span", {}),
        last ? h("button", { class: "btn danger", onclick: onPlay }, "NOW ATTACK IT: MITM-04 ▸") : h("button", { class: "btn", onclick: () => go(at + 1) }, `NEXT: ${LESSONS[at + 1].short.toUpperCase()} ▸`),
      ),
    );
  }

  show();
  return h(
    "main",
    { class: "primer" },
    h("button", { class: "btn ghost small", onclick: onBack }, "◂ BACK"),
    h("h1", { class: "primer-title" }, "Encryption 101"),
    h("p", { class: "primer-lede" }, "How two strangers can talk in private on a line that everyone can hear. Six short lessons, and the encryption in them is real."),
    nav,
    stage,
  );
}
