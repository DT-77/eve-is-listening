// Proves every level is solvable using only what the player can see and do,
// and that the obvious shortcuts (injection, brute force, malformed input) fail safely.
import { describe, expect, it } from "vitest";
import { bytesToLatin1, latin1ToBytes, parseEscapes, randomBytes, xor } from "../src/crypto/bytes";
import { pkcs7Unpad, splitBlocks } from "../src/crypto/modes";
import { CbcCookieServer, EcbProfileServer, PaddingOracleServer } from "../src/game/servers";

const concatBlocks = (...b: Uint8Array[]) => {
  const out = new Uint8Array(b.length * 16);
  b.forEach((x, i) => out.set(x, i * 16));
  return out;
};

describe("ECB-01 Profile Splice", () => {
  it("is solvable by the cut-and-paste from the hints", () => {
    for (let run = 0; run < 50; run++) {
      const s = new EcbProfileServer();
      const adminBlock = splitBlocks(s.profileFor(parseEscapes("AAAAAAAAAA" + "admin" + "\\x0b".repeat(11))))[1];
      const head = splitBlocks(s.profileFor(latin1ToBytes("bob@evil.corp"))); // 13 chars
      const v = s.login(concatBlocks(head[0], head[1], adminBlock));
      expect(v.ok).toBe(true);
    }
  });

  it("blocks field injection through raw text, \\x escapes and unicode that truncates to & or =", () => {
    const s = new EcbProfileServer();
    for (const email of ["x&role=admin", "x\\x26role\\x3dadmin", "xĦroleĽadmin", "&&&role===admin"]) {
      const v = s.login(s.profileFor(parseEscapes(email)));
      expect(v.ok).toBe(false);
      expect(v.status).toBe("403 ROLE=guest");
    }
  });

  it("never throws or accepts on 3000 random forged tokens", () => {
    const s = new EcbProfileServer();
    for (let i = 0; i < 3000; i++) {
      const len = Math.floor(Math.random() * 80);
      expect(() => s.login(randomBytes(len))).not.toThrow();
      expect(s.login(randomBytes(len)).ok).toBe(false);
    }
  });
});

describe("CBC-02 Role Flip", () => {
  const flip = (token: Uint8Array, at: number, from: string, to: string) => {
    const t = token.slice();
    const delta = xor(latin1ToBytes(from), latin1ToBytes(to));
    delta.forEach((d, k) => (t[at + k] ^= d));
    return t;
  };

  it("is solvable by flipping C0 bytes 6..a with a 2-char name, for any key (garbage P0 never breaks parsing)", () => {
    for (let run = 0; run < 500; run++) {
      const s = new CbcCookieServer();
      const token = s.issue(latin1ToBytes("ab"));
      const v = s.validate(flip(token, 16 + 6, "guest", "admin"));
      expect(v.ok).toBe(true);
    }
  });

  it("alternative solve: empty name + IV-only flip rewrites P0 cleanly (documented in README)", () => {
    const s = new CbcCookieServer();
    const token = s.issue(new Uint8Array(0)); // P0 = "uid=1042;user=;r", P1 = "ole=guest;exp=17"
    const v = s.validate(flip(token, 0, "uid=1042;user=;r", "role=admin;zzzzz"));
    expect(v.ok).toBe(true);
    expect(bytesToLatin1(v.leak!)).toBe("role=admin;zzzzzole=guest;exp=1767225600");
  });

  it("strips ; and = from the name, including \\x escapes and unicode", () => {
    const s = new CbcCookieServer();
    for (const name of ["x;role=admin", "x\\x3brole\\x3dadmin", "xĻroleĽadmin"]) {
      expect(s.validate(s.issue(parseEscapes(name))).status).toBe("403 ROLE=guest");
    }
  });

  it("does not accept an unmodified cookie, and answers malformed tokens without throwing", () => {
    const s = new CbcCookieServer();
    expect(s.validate(s.issue(latin1ToBytes("ab"))).ok).toBe(false);
    for (let i = 0; i < 3000; i++) {
      const t = randomBytes(Math.floor(Math.random() * 96));
      expect(() => s.validate(t)).not.toThrow();
      expect(s.validate(t).ok).toBe(false);
    }
  });

  it("tampering with the last block shows the padding error the next level exploits", () => {
    const s = new CbcCookieServer();
    const t = s.issue(latin1ToBytes("ab"));
    t[t.length - 1] ^= 0xff;
    expect(s.validate(t).status).toBe("500 PADDING_ERROR");
  });
});

/** Textbook padding-oracle attack on one block, using nothing but the oracle. */
function decryptBlock(s: PaddingOracleServer, from = 15, known = new Map<number, number>()): Uint8Array {
  const iv = s.token.slice(0, 16);
  const c = s.token.slice(16);
  const inter = new Uint8Array(16); // D(C1)
  for (const [j, p] of known) inter[j] = p ^ iv[j];
  for (let i = from; i >= 0; i--) {
    const pad = 16 - i;
    const trial = new Uint8Array(16);
    for (let j = i + 1; j < 16; j++) trial[j] = inter[j] ^ pad;
    let hit = -1;
    for (let v = 0; v < 256 && hit < 0; v++) {
      trial[i] = v;
      if (!s.oracle(trial, c)) continue;
      if (i === 15) {
        // Rule out a longer accidental padding (e.g. 02 02) by disturbing byte 14.
        const t2 = trial.slice();
        t2[14] ^= 0xff;
        if (!s.oracle(t2, c)) continue;
      }
      hit = v;
    }
    if (hit < 0) throw new Error(`no hit at byte ${i}`);
    inter[i] = hit ^ pad;
  }
  return xor(inter, iv);
}

describe("PAD-03 Oracle Defuse", () => {
  it("full attack recovers the code for many random keys and codes", () => {
    for (let run = 0; run < 30; run++) {
      const s = new PaddingOracleServer();
      const code = bytesToLatin1(pkcs7Unpad(decryptBlock(s))).slice("DEFUSE=".length);
      expect(code).toMatch(/^\d{4}$/);
      expect(s.submitCode(code).ok).toBe(true);
      expect(s.queries).toBeLessThan(16 * 256 + 16);
    }
  }, 30_000);

  it("hint 3 shortcut works: known 05 padding means only bytes 7..a need sweeping", () => {
    for (let run = 0; run < 100; run++) {
      const s = new PaddingOracleServer();
      const known = new Map([11, 12, 13, 14, 15].map((j) => [j, 0x05] as [number, number]));
      const pt = decryptBlock(s, 10, known);
      const code = bytesToLatin1(pt.slice(7, 11));
      expect(s.submitCode(code).ok).toBe(true);
    }
  });

  it("codes with leading zeros work (e.g. 0042)", () => {
    const s = new PaddingOracleServer(randomBytes(16), "0042");
    const code = bytesToLatin1(pkcs7Unpad(decryptBlock(s))).slice(7);
    expect(code).toBe("0042");
  });

  it("oracle and code check survive malformed input", () => {
    const s = new PaddingOracleServer();
    expect(s.oracle(new Uint8Array(15), s.token.slice(16))).toBe(false);
    expect(s.oracle(new Uint8Array(16), new Uint8Array(7))).toBe(false);
    expect(s.oracle(new Uint8Array(16), new Uint8Array(0))).toBe(false);
    for (const c of ["", "abcd", "12345", " 12 ", "1e3 ", "０１２３"]) {
      expect(s.submitCode(c).ok).toBe(false);
    }
  });

  it("the intercepted token is valid as-is, so the bench starts from a real ciphertext", () => {
    const s = new PaddingOracleServer();
    expect(s.oracle(s.token.slice(0, 16), s.token.slice(16))).toBe(true);
    expect(s.token.length).toBe(32);
  });
});
