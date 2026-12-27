// Level 4 and the logic behind the lessons.
import { describe, expect, it } from "vitest";
import { fingerprint, sharedKey } from "../src/crypto/box";
import { bytesToLatin1, latin1ToBytes, randomBytes, toHex } from "../src/crypto/bytes";
import { exchangeKeys } from "../src/crypto/curve25519";
import { open, seal } from "../src/crypto/gcm";
import { judge, makeQuiz } from "../src/game/cert-quiz";
import { type EveMode, runHandshake } from "../src/game/handshake";
import { KeyExchangeServer } from "../src/game/servers";
import { G, P, crack, powMod } from "../src/game/small-dh";

const forge = (order: string) => latin1ToBytes(order.replace("ORDER=HOLD", "ORDER=DISARM"));

describe("MITM-04 Middle Man", () => {
  it("is solvable with one key of your own and what is on the line", () => {
    for (let i = 0; i < 15; i++) {
      const s = new KeyExchangeServer();
      const me = exchangeKeys();
      expect(s.connect(me.pub, me.pub).ok).toBe(true);
      const order = bytesToLatin1(open(sharedKey(me.priv, s.hqPublic), s.order!)!);
      expect(order).toMatch(/^ORDER=HOLD;PASS=\d{4}$/);
      expect(s.deliver(seal(sharedKey(me.priv, s.devicePublic), forge(order))).ok).toBe(true);
    }
  });

  it("locks you out when the real keys go through", () => {
    const s = new KeyExchangeServer();
    const me = exchangeKeys();
    s.connect(s.devicePublic, s.hqPublic);
    for (const pub of [s.hqPublic, s.devicePublic, me.pub]) expect(open(sharedKey(me.priv, pub), s.order!)).toBeNull();
    expect(s.deliver(s.order!).status).toBe("202 ORDER=HOLD, STILL ARMED"); // HQ's own order arrives, nothing is won
  });

  it("needs both sides: swapping only one key is not enough", () => {
    const me = exchangeKeys();
    const a = new KeyExchangeServer();
    a.connect(me.pub, a.hqPublic); // you can read HQ, but not talk to the device
    const order = bytesToLatin1(open(sharedKey(me.priv, a.hqPublic), a.order!)!);
    expect(a.deliver(seal(sharedKey(me.priv, a.devicePublic), forge(order))).status).toBe("400 BAD_TAG");
    const b = new KeyExchangeServer();
    b.connect(b.devicePublic, me.pub); // you can talk to the device, but don't know today's pass number
    const guess = seal(sharedKey(me.priv, b.devicePublic), latin1ToBytes("ORDER=DISARM"));
    expect(b.deliver(guess).status).toBe("401 WRONG_PASS");
  });

  it("refuses edited, replayed and random messages, weak keys and a second connect", () => {
    const s = new KeyExchangeServer();
    const me = exchangeKeys();
    expect(s.deliver(randomBytes(60)).status).toBe("425 NO_KEY_YET");
    expect(s.connect(new Uint8Array(32), me.pub).status).toBe("400 BAD_KEY");
    expect(s.connect(me.pub, new Uint8Array(32)).status).toBe("400 BAD_KEY");
    expect(s.connect(me.pub, new Uint8Array(5)).status).toBe("400 BAD_KEY");
    expect(s.order).toBeNull();
    s.connect(me.pub, me.pub);
    expect(s.connect(me.pub, me.pub).status).toBe("409 LINE_ALREADY_UP");
    expect(s.deliver(s.order!).status).toBe("400 BAD_TAG"); // sealed for you, not for the device
    for (let i = 0; i < 200; i++) expect(s.deliver(randomBytes(Math.floor(Math.random() * 80))).ok).toBe(false);
  });

  it("Elite: a two-character check stops a plain swap, but a searched key passes it", () => {
    const s = new KeyExchangeServer({ checkChars: 2 });
    const search = (prefix: string) => {
      for (;;) {
        const k = exchangeKeys();
        if (fingerprint(k.pub).startsWith(prefix)) return k;
      }
    };
    const wrong = [...Array(20)].map(exchangeKeys).find((k) => !fingerprint(k.pub).startsWith(fingerprint(s.devicePublic).slice(0, 2)))!;
    expect(s.connect(wrong.pub, wrong.pub).status).toMatch(/^403 HQ/);
    const forHq = search(fingerprint(s.devicePublic).slice(0, 2));
    const forDevice = search(fingerprint(s.hqPublic).slice(0, 2));
    expect(s.connect(forHq.pub, forDevice.pub).ok).toBe(true);
    const order = bytesToLatin1(open(sharedKey(forHq.priv, s.hqPublic), s.order!)!);
    expect(s.deliver(seal(sharedKey(forDevice.priv, s.devicePublic), forge(order))).ok).toBe(true);
  });
});

describe("lesson 3: small numbers", () => {
  it("both sides always agree, and Eve always finds the secret", () => {
    expect(new Set(Array.from({ length: P - 1 }, (_, i) => powMod(G, i + 1))).size).toBe(P - 1);
    for (let i = 0; i < 300; i++) {
      const a = 1 + Math.floor(Math.random() * (P - 2));
      const b = 1 + Math.floor(Math.random() * (P - 2));
      expect(powMod(powMod(G, b), a)).toBe(powMod(powMod(G, a), b));
      expect(crack(powMod(G, a))).toEqual({ secret: a, tries: a });
    }
  });
});

describe("lesson 5: certificates", () => {
  it("has one good certificate, and each bad one fails for exactly the reason given", () => {
    for (let i = 0; i < 8; i++) {
      const q = makeQuiz();
      expect(q.cards).toHaveLength(5);
      for (const c of q.cards) expect(judge(q, c.cert)).toEqual(c.problem ? [c.problem] : []);
      expect(q.cards.filter((c) => c.problem === null)).toHaveLength(1);
    }
  });
});

describe("lesson 6: HTTPS", () => {
  const run = (m: EveMode) => runHandshake(m);

  it("works when Eve only listens, and she can't read anything", () => {
    const r = run("listens");
    expect(r.accepted).toBe(true);
    expect(r.siteReads).toBe(r.request);
    expect(r.eveReads).toBeNull();
  });

  it("stops Eve's own certificate because of its signer, and a copied one because of the signature", () => {
    const own = run("own-cert");
    expect(own).toMatchObject({ certProblems: ["issuer"], signatureOk: true, accepted: false, sealed: null, eveReads: null });
    const copied = run("copied-cert");
    expect(copied).toMatchObject({ certProblems: [], signatureOk: false, accepted: false, sealed: null, eveReads: null });
    expect(toHex(copied.gotPub)).not.toBe(toHex(copied.sitePub));
  });
});
