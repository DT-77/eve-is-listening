// Key-free predictions: what the attacker can work out from the public message format alone.
// Used for live previews. Nothing here touches a server's key.

import { BLOCK, splitBlocks } from "../crypto/modes";

/** same = unchanged, flip = changed on purpose, junk = unpredictable garbage, unknown = never known. */
export type ByteState = "same" | "flip" | "junk" | "unknown";
export interface PredByte {
  v: number | null;
  s: ByteState;
}

/**
 * CBC decryption of an edited token, predicted without the key.
 * P'[i] = D(C'[i]) ⊕ C'[i−1]. If C[i] is untouched, D(C[i]) is unchanged, so P'[i] = P[i] ⊕ (C[i−1] ⊕ C'[i−1]).
 * If C[i] itself was edited, D(C'[i]) is unpredictable: the whole block becomes junk.
 * @param orig  IV ‖ C as issued
 * @param edited IV′ ‖ C′ (same length)
 * @param plain the padded plaintext the attacker knows from the public format
 */
export function predictCbc(orig: Uint8Array, edited: Uint8Array, plain: Uint8Array): PredByte[][] {
  if (orig.length !== edited.length || orig.length !== plain.length + BLOCK) throw new Error("length mismatch");
  const o = splitBlocks(orig);
  const e = splitBlocks(edited);
  const p = splitBlocks(plain);
  return p.map((pb, i) => {
    const touched = o[i + 1].some((b, j) => b !== e[i + 1][j]);
    if (touched) return Array.from({ length: BLOCK }, () => ({ v: null, s: "junk" as const }));
    return Array.from(pb, (b, j) => {
      const delta = o[i][j] ^ e[i][j];
      return { v: b ^ delta, s: delta ? ("flip" as const) : ("same" as const) };
    });
  });
}

/** Predicted text, with unknowable bytes shown as "?". */
export function predText(blocks: PredByte[][]): string {
  return blocks
    .flat()
    .map((b) => (b.v === null ? "?" : String.fromCharCode(b.v)))
    .join("");
}

/** The value of `role` in the predicted plaintext, if every byte of it is predictable. */
export function predRole(blocks: PredByte[][], sep: string): string | null {
  const flat = blocks.flat();
  const text = predText(blocks);
  // Find the last "role=" whose bytes are all known (junk could in theory spell anything, so ignore it).
  let at = -1;
  for (let k = text.indexOf("role="); k >= 0; k = text.indexOf("role=", k + 1)) {
    if (flat.slice(k, k + 5).every((b) => b.v !== null)) at = k;
  }
  if (at < 0) return null;
  let end = at + 5;
  while (end < flat.length && flat[end].v !== null && text[end] !== sep && flat[end].v! >= 0x20) end++;
  return text.slice(at + 5, end);
}

/** Does the predicted last block end in valid PKCS#7 padding? null = can't tell (junk). */
export function predPaddingOk(blocks: PredByte[][]): boolean | null {
  const last = blocks[blocks.length - 1];
  if (!last || last.some((b) => b.v === null)) return null;
  const n = last[BLOCK - 1].v!;
  if (n < 1 || n > BLOCK) return false;
  return last.slice(BLOCK - n).every((b) => b.v === n);
}
