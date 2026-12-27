// Padding-oracle bookkeeping, the same arithmetic the player does by hand in Operator/Elite.
// Recruit uses it to fill in the notebook automatically and explain each step.

import { BLOCK } from "../crypto/modes";

export type Oracle = (iv: Uint8Array, ct: Uint8Array) => boolean;

/**
 * Keep only hits that are real: disturb the byte to the left and re-ask the oracle.
 * A false hit only had valid padding because that byte happened to complete a longer padding
 * (e.g. 02 02 when aiming for 01), so it disappears; the true hit survives.
 */
export function confirmHits(oracle: Oracle, iv: Uint8Array, ct: Uint8Array, i: number, hits: number[]): number[] {
  if (hits.length <= 1 || i === 0) return hits;
  return hits.filter((v) => {
    const t = iv.slice();
    t[i] = v;
    t[i - 1] ^= 0xff;
    return oracle(t, ct);
  });
}

export class OracleNotebook {
  /** D(C1), the block-cipher output before the CBC XOR. null = not recovered yet. */
  readonly d: (number | null)[] = Array(BLOCK).fill(null);
  readonly iv: Uint8Array;

  constructor(iv: Uint8Array) {
    this.iv = iv.slice();
  }

  plain(j: number): number | null {
    const d = this.d[j];
    return d === null ? null : d ^ this.iv[j];
  }

  /** The byte to attack next: the rightmost unknown byte whose tail is fully known. */
  nextTarget(): number | null {
    for (let i = BLOCK - 1; i >= 0; i--) if (this.d[i] === null) return i;
    return null;
  }

  /** IV′ that forces the bytes right of i to the padding value 16−i (byte i left at 0). */
  aim(i: number): Uint8Array {
    const pad = BLOCK - i;
    const out = new Uint8Array(BLOCK);
    for (let j = i + 1; j < BLOCK; j++) {
      const d = this.d[j];
      if (d === null) throw new Error(`D[${j}] unknown`);
      out[j] = d ^ pad;
    }
    return out;
  }

  /** Is ivPrime's tail (right of i) set up for padding 16−i? Otherwise a hit at i means nothing. */
  tailReady(i: number, ivPrime: Uint8Array): boolean {
    const pad = BLOCK - i;
    for (let j = i + 1; j < BLOCK; j++) {
      const d = this.d[j];
      if (d === null || (ivPrime[j] ^ d) !== pad) return false;
    }
    return true;
  }

  /**
   * Record a confirmed single hit v at byte i: IV′[i] ⊕ D[i] = 16−i, so D[i] = v ⊕ (16−i).
   * After the last byte, the plaintext value there is the padding length n, which reveals
   * the n−1 padding bytes before it for free.
   */
  record(i: number, v: number): { d: number; p: number; freebies: number[] } {
    const d = v ^ (BLOCK - i);
    this.d[i] = d;
    const freebies: number[] = [];
    if (i === BLOCK - 1) {
      const n = d ^ this.iv[i];
      if (n >= 2 && n <= BLOCK) {
        for (let j = BLOCK - n; j < BLOCK - 1; j++) {
          if (this.d[j] === null) {
            this.d[j] = n ^ this.iv[j];
            freebies.push(j);
          }
        }
      }
    }
    return { d, p: d ^ this.iv[i], freebies };
  }

  /** Padding length, once byte f is known. */
  padLen(): number | null {
    const n = this.plain(BLOCK - 1);
    return n !== null && n >= 1 && n <= BLOCK ? n : null;
  }
}
