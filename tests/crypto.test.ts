import { createCipheriv } from "node:crypto";
import { describe, expect, it } from "vitest";
import { Aes128 } from "../src/crypto/aes";
import { fromHex, parseEscapes, randomBytes, toHex } from "../src/crypto/bytes";
import {
  PaddingError,
  cbcDecrypt,
  cbcEncrypt,
  ecbDecrypt,
  ecbEncrypt,
  pkcs7Pad,
  pkcs7Unpad,
} from "../src/crypto/modes";

describe("AES-128 block", () => {
  it("matches the FIPS-197 appendix C.1 vector", () => {
    const aes = new Aes128(fromHex("000102030405060708090a0b0c0d0e0f"));
    const ct = aes.encryptBlock(fromHex("00112233445566778899aabbccddeeff"));
    expect(toHex(ct)).toBe("69c4e0d86a7b0430d8cdb78070b4c55a");
    expect(toHex(aes.decryptBlock(ct))).toBe("00112233445566778899aabbccddeeff");
  });

  it("matches node:crypto on random keys and blocks", () => {
    for (let i = 0; i < 200; i++) {
      const key = randomBytes(16);
      const block = randomBytes(16);
      const c = createCipheriv("aes-128-ecb", key, null);
      c.setAutoPadding(false);
      const expected = Buffer.concat([c.update(block), c.final()]);
      const aes = new Aes128(key);
      expect(toHex(aes.encryptBlock(block))).toBe(expected.toString("hex"));
      expect(toHex(aes.decryptBlock(aes.encryptBlock(block)))).toBe(toHex(block));
    }
  });
});

describe("modes", () => {
  it("CBC matches node:crypto aes-128-cbc with PKCS#7", () => {
    for (let len = 0; len < 50; len++) {
      const key = randomBytes(16);
      const iv = randomBytes(16);
      const pt = randomBytes(len);
      const c = createCipheriv("aes-128-cbc", key, iv);
      const expected = Buffer.concat([c.update(pt), c.final()]);
      const aes = new Aes128(key);
      const ct = cbcEncrypt(aes, iv, pt);
      expect(toHex(ct)).toBe(expected.toString("hex"));
      expect(toHex(cbcDecrypt(aes, iv, ct))).toBe(toHex(pt));
    }
  });

  it("ECB matches node:crypto aes-128-ecb with PKCS#7", () => {
    const key = randomBytes(16);
    const pt = randomBytes(37);
    const c = createCipheriv("aes-128-ecb", key, null);
    const expected = Buffer.concat([c.update(pt), c.final()]);
    const aes = new Aes128(key);
    expect(toHex(ecbEncrypt(aes, pt))).toBe(expected.toString("hex"));
    expect(toHex(ecbDecrypt(aes, ecbEncrypt(aes, pt)))).toBe(toHex(pt));
  });

  it("PKCS#7 pads aligned input with a full block and rejects bad padding", () => {
    expect(pkcs7Pad(new Uint8Array(16)).length).toBe(32);
    expect(() => pkcs7Unpad(fromHex("41".repeat(15) + "00"))).toThrow(PaddingError);
    expect(() => pkcs7Unpad(fromHex("41".repeat(14) + "0302"))).toThrow(PaddingError);
    expect(toHex(pkcs7Unpad(fromHex("41".repeat(14) + "0202")))).toBe("41".repeat(14));
  });

  it("parses \\xNN escapes", () => {
    expect(toHex(parseEscapes("a\\x0bb"))).toBe("610b62");
  });
});
