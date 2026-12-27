import { Aes128 } from "./aes";
import { concat, xor } from "./bytes";

export const BLOCK = 16;

export class PaddingError extends Error {
  constructor() {
    super("invalid PKCS#7 padding");
    this.name = "PaddingError";
  }
}

export function pkcs7Pad(data: Uint8Array): Uint8Array {
  const n = BLOCK - (data.length % BLOCK); // always 1..16, a full block if already aligned
  const out = new Uint8Array(data.length + n);
  out.set(data);
  out.fill(n, data.length);
  return out;
}

export function pkcs7Unpad(data: Uint8Array): Uint8Array {
  if (data.length === 0 || data.length % BLOCK !== 0) throw new PaddingError();
  const n = data[data.length - 1];
  if (n < 1 || n > BLOCK) throw new PaddingError();
  for (let i = data.length - n; i < data.length; i++) {
    if (data[i] !== n) throw new PaddingError();
  }
  return data.slice(0, data.length - n);
}

export function splitBlocks(data: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  for (let i = 0; i < data.length; i += BLOCK) out.push(data.slice(i, i + BLOCK));
  return out;
}

function requireAligned(ct: Uint8Array) {
  if (ct.length === 0 || ct.length % BLOCK !== 0) {
    throw new Error(`ciphertext length ${ct.length} is not a multiple of ${BLOCK}`);
  }
}

// ECB: every block encrypted independently. Identical plaintext blocks leak, and blocks can be reordered.
export function ecbEncrypt(aes: Aes128, pt: Uint8Array): Uint8Array {
  return concat(...splitBlocks(pkcs7Pad(pt)).map((b) => aes.encryptBlock(b)));
}

export function ecbDecrypt(aes: Aes128, ct: Uint8Array): Uint8Array {
  requireAligned(ct);
  return pkcs7Unpad(concat(...splitBlocks(ct).map((b) => aes.decryptBlock(b))));
}

// CBC: P_i = D(C_i) XOR C_{i-1}. Flipping a bit in C_{i-1} flips the same bit in P_i.
export function cbcEncrypt(aes: Aes128, iv: Uint8Array, pt: Uint8Array): Uint8Array {
  let prev = iv;
  const out: Uint8Array[] = [];
  for (const b of splitBlocks(pkcs7Pad(pt))) {
    prev = aes.encryptBlock(xor(b, prev));
    out.push(prev);
  }
  return concat(...out);
}

/** CBC decrypt without stripping padding: what the server "sees" before validation. */
export function cbcDecryptRaw(aes: Aes128, iv: Uint8Array, ct: Uint8Array): Uint8Array {
  requireAligned(ct);
  let prev = iv;
  const out: Uint8Array[] = [];
  for (const b of splitBlocks(ct)) {
    out.push(xor(aes.decryptBlock(b), prev));
    prev = b;
  }
  return concat(...out);
}

export function cbcDecrypt(aes: Aes128, iv: Uint8Array, ct: Uint8Array): Uint8Array {
  return pkcs7Unpad(cbcDecryptRaw(aes, iv, ct));
}
