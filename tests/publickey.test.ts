// The lessons and level 4 run on hand-written code. These tests compare it with the published
// test values and with Node's own crypto, on random input.
import * as node from "node:crypto";
import { describe, expect, it } from "vitest";
import { fingerprint, lockFor, sharedKey, unlockWith } from "../src/crypto/box";
import { fromHex, latin1ToBytes, randomBytes, toHex } from "../src/crypto/bytes";
import { type CertBody, issue, problems } from "../src/crypto/cert";
import { exchangeKeys, sign, signingKeys, verify, x25519 } from "../src/crypto/curve25519";
import { NONCE, TAG, open, seal } from "../src/crypto/gcm";
import { hkdf, hmacSha256, sha256, sha512 } from "../src/crypto/sha2";

const b64 = (b: Uint8Array) => Buffer.from(b).toString("base64url");
const nodeKey = (crv: "X25519" | "Ed25519", pub: Uint8Array, priv?: Uint8Array) =>
  priv
    ? node.createPrivateKey({ key: { kty: "OKP", crv, x: b64(pub), d: b64(priv) }, format: "jwk" })
    : node.createPublicKey({ key: { kty: "OKP", crv, x: b64(pub) }, format: "jwk" });
const len = (max: number) => Math.floor(Math.random() * max);

describe("SHA-2, HMAC, HKDF", () => {
  it("matches the published values for 'abc'", () => {
    expect(toHex(sha256(latin1ToBytes("abc")))).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(toHex(sha512(latin1ToBytes("abc")))).toMatch(/^ddaf35a193617abacc417349ae204131/);
  });

  it("matches Node for every length around the block edges, and for random input", () => {
    const sizes = [...Array.from({ length: 260 }, (_, i) => i), ...Array.from({ length: 40 }, () => len(3000))];
    for (const n of sizes) {
      const m = randomBytes(n);
      expect(toHex(sha256(m))).toBe(node.createHash("sha256").update(m).digest("hex"));
      expect(toHex(sha512(m))).toBe(node.createHash("sha512").update(m).digest("hex"));
    }
  });

  it("matches Node for HMAC and HKDF", () => {
    for (let i = 0; i < 60; i++) {
      const [k, m, salt, info] = [randomBytes(len(150)), randomBytes(len(200)), randomBytes(len(80)), randomBytes(len(40))];
      expect(toHex(hmacSha256(k, m))).toBe(node.createHmac("sha256", k).update(m).digest("hex"));
      const size = 1 + len(100);
      expect(toHex(hkdf(m, salt, info, size))).toBe(Buffer.from(node.hkdfSync("sha256", m, salt, info, size)).toString("hex"));
    }
  });
});

describe("AES-128-GCM", () => {
  it("gives the same bytes as Node", () => {
    for (let i = 0; i < 120; i++) {
      const [key, nonce, msg, aad] = [randomBytes(16), randomBytes(NONCE), randomBytes(len(90)), randomBytes(len(40))];
      const c = node.createCipheriv("aes-128-gcm", key, nonce);
      c.setAAD(aad);
      const want = Buffer.concat([nonce, c.update(msg), c.final(), c.getAuthTag()]).toString("hex");
      const box = seal(key, msg, aad, nonce);
      expect(toHex(box)).toBe(want);
      expect(toHex(open(key, box, aad)!)).toBe(toHex(msg));
    }
  });

  it("refuses every single flipped bit, a wrong key, other extra data and short input", () => {
    const key = randomBytes(16);
    const aad = latin1ToBytes("to ben");
    const box = seal(key, latin1ToBytes("meet at noon"), aad);
    for (let bit = 0; bit < box.length * 8; bit++) {
      const t = box.slice();
      t[bit >> 3] ^= 1 << (bit & 7);
      expect(open(key, t, aad)).toBeNull();
    }
    expect(open(randomBytes(16), box, aad)).toBeNull();
    expect(open(key, box)).toBeNull();
    for (let n = 0; n < NONCE + TAG; n++) expect(open(key, box.slice(0, n), aad)).toBeNull();
  });
});

describe("X25519", () => {
  it("matches the RFC 7748 test value", () => {
    const k = fromHex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    const u = fromHex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    expect(toHex(x25519(k, u))).toBe("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");
  });

  it("agrees with Node, and both sides get the same secret", () => {
    for (let i = 0; i < 40; i++) {
      const a = exchangeKeys();
      const b = exchangeKeys();
      const want = node.diffieHellman({ privateKey: nodeKey("X25519", a.pub, a.priv), publicKey: nodeKey("X25519", b.pub) }).toString("hex");
      expect(toHex(x25519(a.priv, b.pub))).toBe(want);
      expect(toHex(x25519(b.priv, a.pub))).toBe(want);
    }
  });

  it("refuses public keys that force a guessable secret", () => {
    for (const bad of ["00".repeat(32), "01" + "00".repeat(31), "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"]) {
      expect(() => sharedKey(randomBytes(32), fromHex(bad))).toThrow("guess");
    }
  });
});

describe("Ed25519", () => {
  it("matches the RFC 8032 test value for an empty message", () => {
    const k = signingKeys(fromHex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"));
    expect(toHex(k.pub)).toBe("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    expect(toHex(sign(k, new Uint8Array(0)))).toMatch(/^e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155/);
  });

  it("agrees with Node in both directions", () => {
    for (let i = 0; i < 25; i++) {
      const k = signingKeys();
      const m = randomBytes(len(200));
      const sig = sign(k, m);
      expect(toHex(sig)).toBe(node.sign(null, m, nodeKey("Ed25519", k.pub, k.priv)).toString("hex"));
      expect(verify(k.pub, m, sig)).toBe(true);
    }
  });

  it("refuses changed messages, changed signatures, other people's keys and garbage", () => {
    const k = signingKeys();
    const m = latin1ToBytes("pay ben 20");
    const sig = sign(k, m);
    expect(verify(k.pub, latin1ToBytes("pay ben 90"), sig)).toBe(false);
    expect(verify(signingKeys().pub, m, sig)).toBe(false);
    for (let i = 0; i < 64; i++) {
      const t = sig.slice();
      t[i] ^= 1;
      expect(verify(k.pub, m, t)).toBe(false);
    }
    for (let i = 0; i < 30; i++) expect(verify(randomBytes(32), m, randomBytes(64))).toBe(false);
    expect(verify(k.pub, m, new Uint8Array(0))).toBe(false);
  });
});

describe("boxes and certificates", () => {
  it("only the owner of the key pair can open a box", () => {
    const ben = exchangeKeys();
    const eve = exchangeKeys();
    const msg = latin1ToBytes("the code is 4821");
    const box = lockFor(ben.pub, msg);
    expect(toHex(unlockWith(ben, box)!)).toBe(toHex(msg));
    expect(unlockWith(eve, box)).toBeNull();
    expect(unlockWith({ priv: ben.pub, pub: ben.pub }, box)).toBeNull(); // the public key can't open it
    expect(unlockWith(ben, box.slice(0, 20))).toBeNull();
    expect(fingerprint(ben.pub)).toMatch(/^[0-9a-f]{64}$/);
  });

  it("finds each problem, and none in a good certificate", () => {
    const ca = signingKeys();
    const roots = new Map([["North Root", ca.pub]]);
    const now = Date.UTC(2027, 0, 1);
    const day = 86_400_000;
    const body: CertBody = { site: "bank.example", pub: signingKeys().pub, from: now - 30 * day, until: now + 60 * day, issuer: "North Root" };
    const check = (c: Partial<CertBody>, signer = ca) => problems(issue(signer, { ...body, ...c }), "bank.example", now, roots);
    expect(check({})).toEqual([]);
    expect(check({ site: "bank.example.login.test" })).toEqual(["name"]);
    expect(check({ until: now - day })).toEqual(["date"]);
    expect(check({ from: now + day })).toEqual(["date"]);
    expect(check({ issuer: "Quick Certs" })).toEqual(["issuer"]);
    expect(check({}, signingKeys())).toEqual(["signature"]); // claims a trusted issuer, signed by somebody else
    expect(problems({ ...issue(ca, body), pub: signingKeys().pub }, "bank.example", now, roots)).toEqual(["signature"]);
  });
});
