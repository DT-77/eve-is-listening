// Elite hides the message formats, Recruit leans on previews and the oracle notebook.
// These tests prove Elite is still solvable from observable behaviour alone, and that the
// Recruit/Operator previews agree with what the server really decrypts.
import { describe, expect, it } from "vitest";
import { bytesToLatin1, latin1ToBytes, parseEscapes, randomBytes, xor } from "../src/crypto/bytes";
import { pkcs7Pad, splitBlocks } from "../src/crypto/modes";
import { OracleNotebook, confirmHits } from "../src/game/oracle-math";
import { predPaddingOk, predRole, predText, predictCbc } from "../src/game/predict";
import { CbcCookieServer, EcbProfileServer, PaddingOracleServer } from "../src/game/servers";
import { randomUid } from "../src/game/tiers";

const join = (bs: Uint8Array[]) => {
  const out = new Uint8Array(bs.length * 16);
  bs.forEach((b, i) => out.set(b, i * 16));
  return out;
};

/** Shortest input length at which the ciphertext grows by a block: reveals hidden field lengths. */
function jumpLength(encrypt: (s: string) => Uint8Array): number {
  const base = encrypt("").length;
  for (let n = 1; n <= 16; n++) if (encrypt("a".repeat(n)).length > base) return n;
  throw new Error("no jump");
}

describe("randomUid", () => {
  it("gives 1..4 digits with no leading zero", () => {
    for (let i = 0; i < 2000; i++) expect(randomUid()).toMatch(/^[1-9]\d{0,3}$/);
  });
});

describe("Elite ECB-01 (uid of unknown length)", () => {
  it("is solvable by finding the block boundary from token lengths", () => {
    for (let run = 0; run < 200; run++) {
      const s = new EcbProfileServer(randomBytes(16), randomUid());
      const L = jumpLength((e) => s.profileFor(latin1ToBytes(e)));
      const head = splitBlocks(s.profileFor(latin1ToBytes("x".repeat(L + 5)))).slice(0, -1); // ends in "role="
      const admin = splitBlocks(s.profileFor(parseEscapes("AAAAAAAAAAadmin" + "\\x0b".repeat(11))))[1];
      expect(s.login(join([...head, admin])).ok).toBe(true);
    }
  });
});

describe("Elite CBC-02 (uid of unknown length)", () => {
  it("is solvable: the length jump reveals the uid length, then flip C0", () => {
    for (let run = 0; run < 200; run++) {
      const s = new CbcCookieServer(randomBytes(16), randomUid());
      const L = jumpLength((n) => s.issue(latin1ToBytes(n)));
      const u = (((12 - L) % 16) + 16) % 16; // 36 + u + L ≡ 0 (mod 16)
      // P0 turns to junk, so all of ";role=guest" must sit in P1: a name of 6−u chars makes P1 = ";role=guest;exp=".
      const t = s.issue(latin1ToBytes("x".repeat(6 - u)));
      const delta = xor(latin1ToBytes("guest"), latin1ToBytes("admin"));
      delta.forEach((d, k) => (t[16 + 6 + k] ^= d));
      expect(s.validate(t).ok).toBe(true);
    }
  });
});

describe("Elite PAD-03 (code length hidden)", () => {
  for (const digits of [4, 5, 6]) {
    it(`recovers a ${digits}-digit code with the notebook, learning the length from the padding`, () => {
      for (let run = 0; run < 10; run++) {
        const s = new PaddingOracleServer(randomBytes(16), undefined, { digits, lengthPublic: false });
        const iv = s.token.slice(0, 16);
        const c1 = s.token.slice(16);
        const nb = new OracleNotebook(iv);
        const oracle = (a: Uint8Array, b: Uint8Array) => s.oracle(a, b);
        for (let i = nb.nextTarget(); i !== null && i >= 7; i = nb.nextTarget()) {
          const trial = nb.aim(i);
          const hits: number[] = [];
          for (let v = 0; v < 256; v++) {
            trial[i] = v;
            if (s.oracle(trial, c1)) hits.push(v);
          }
          const real = confirmHits(oracle, trial, c1, i, hits);
          expect(real).toHaveLength(1);
          nb.record(i, real[0]);
        }
        const n = nb.padLen()!;
        expect(16 - 7 - n).toBe(digits);
        const code = Array.from({ length: digits }, (_, k) => String.fromCharCode(nb.plain(7 + k)!)).join("");
        expect(s.submitCode(code).ok).toBe(true);
      }
    });
  }

  it("Elite doesn't leak the length through format errors; Operator does", () => {
    const elite = new PaddingOracleServer(randomBytes(16), "12345", { lengthPublic: false });
    expect(elite.submitCode("1234").status).toBe("401 WRONG_CODE");
    const op = new PaddingOracleServer(randomBytes(16), "1234");
    expect(op.submitCode("12345").status).toBe("400 CODE_MUST_BE_4_DIGITS");
    expect(op.submitCode("abcd").status).toBe("400 CODE_MUST_BE_DIGITS");
  });

  it("confirmHits removes the false 02 02 hit", () => {
    // Force the ambiguous case: a block whose plaintext ends in ?? 02 with IV′ = 0 at byte e.
    for (let run = 0; run < 40; run++) {
      const s = new PaddingOracleServer();
      const iv = s.token.slice(0, 16);
      const c1 = s.token.slice(16);
      const nb = new OracleNotebook(iv);
      // learn the true D[e] and D[f] the slow way, then build an IV′ that makes P′[e] = 02
      const t = nb.aim(15);
      const hits: number[] = [];
      for (let v = 0; v < 256; v++) {
        t[15] = v;
        if (s.oracle(t, c1)) hits.push(v);
      }
      const real = confirmHits((a, b) => s.oracle(a, b), t, c1, 15, hits);
      expect(real).toHaveLength(1);
      nb.record(15, real[0]);
      const dE = nb.d[14]!; // padding is 05, so D[e] comes for free
      const t2 = new Uint8Array(16);
      t2[14] = dE ^ 0x02;
      const hits2: number[] = [];
      for (let v = 0; v < 256; v++) {
        t2[15] = v;
        if (s.oracle(t2, c1)) hits2.push(v);
      }
      expect(hits2).toHaveLength(2); // 01 and 02 02
      expect(confirmHits((a, b) => s.oracle(a, b), t2, c1, 15, hits2)).toEqual([real[0]]);
    }
  });
});

describe("CBC live preview", () => {
  it("predicts exactly what the server decrypts, except blocks it marks as junk", () => {
    for (let run = 0; run < 200; run++) {
      const s = new CbcCookieServer();
      const name = latin1ToBytes("ab");
      const orig = s.issue(name);
      const plain = pkcs7Pad(s.plaintextFor(name));
      const edited = orig.slice();
      xor(latin1ToBytes("guest"), latin1ToBytes("admin")).forEach((d, k) => (edited[16 + 6 + k] ^= d));
      const pred = predictCbc(orig, edited, plain);
      expect(pred[0].every((b) => b.s === "junk")).toBe(true);
      expect(predRole(pred, ";")).toBe("admin");
      expect(predPaddingOk(pred)).toBe(true);
      const v = s.validate(edited);
      expect(v.ok).toBe(true);
      expect(predText(pred).slice(16)).toBe(bytesToLatin1(pkcs7Pad(v.leak!)).slice(16));
    }
  });

  it("flags the padding as unknowable when the last block is edited, and wrong when a padding byte is flipped", () => {
    const s = new CbcCookieServer();
    const orig = s.issue(latin1ToBytes("ab"));
    const plain = pkcs7Pad(s.plaintextFor(latin1ToBytes("ab")));
    const a = orig.slice();
    a[a.length - 1] ^= 1;
    expect(predPaddingOk(predictCbc(orig, a, plain))).toBeNull();
    const b = orig.slice();
    b[b.length - 17] ^= 1; // last byte of the second-to-last block flips the final padding byte
    expect(predPaddingOk(predictCbc(orig, b, plain))).toBe(false);
    expect(s.validate(b).status).toBe("500 PADDING_ERROR");
  });
});
