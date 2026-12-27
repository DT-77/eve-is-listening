// AES-128-GCM: counter mode for secrecy, GHASH for the tag that notices every change.
// This is what levels 1 to 3 should have used.

import { Aes128 } from "./aes";
import { concat, randomBytes, xor } from "./bytes";
import { BLOCK, splitBlocks } from "./modes";

export const NONCE = 12;
export const TAG = 16;

const toBig = (b: Uint8Array) => b.reduce((n, v) => (n << 8n) | BigInt(v), 0n);

function fromBig(n: bigint): Uint8Array {
  const out = new Uint8Array(BLOCK);
  for (let i = BLOCK - 1; i >= 0; i--, n >>= 8n) out[i] = Number(n & 0xffn);
  return out;
}

const R = 0xe1n << 120n;

/** Multiply in GF(2^128), in GCM's bit order (first bit = highest). */
function gfMul(x: bigint, y: bigint): bigint {
  let z = 0n;
  let v = y;
  for (let i = 127n; i >= 0n; i--) {
    if ((x >> i) & 1n) z ^= v;
    v = v & 1n ? (v >> 1n) ^ R : v >> 1n;
  }
  return z;
}

const zeroPad = (b: Uint8Array) => concat(b, new Uint8Array((BLOCK - (b.length % BLOCK)) % BLOCK));

function ghash(h: bigint, aad: Uint8Array, ct: Uint8Array): Uint8Array {
  const lengths = new Uint8Array(BLOCK);
  const view = new DataView(lengths.buffer);
  view.setBigUint64(0, BigInt(aad.length) * 8n);
  view.setBigUint64(8, BigInt(ct.length) * 8n);
  let y = 0n;
  for (const b of splitBlocks(concat(zeroPad(aad), zeroPad(ct), lengths))) y = gfMul(y ^ toBig(b), h);
  return fromBig(y);
}

function counterBlock(nonce: Uint8Array, n: number): Uint8Array {
  const b = new Uint8Array(BLOCK);
  b.set(nonce);
  new DataView(b.buffer).setUint32(NONCE, n);
  return b;
}

function ctr(aes: Aes128, nonce: Uint8Array, data: Uint8Array): Uint8Array {
  return concat(...splitBlocks(data).map((b, i) => xor(b, aes.encryptBlock(counterBlock(nonce, i + 2)).slice(0, b.length))));
}

function tagFor(aes: Aes128, nonce: Uint8Array, aad: Uint8Array, ct: Uint8Array): Uint8Array {
  const h = toBig(aes.encryptBlock(new Uint8Array(BLOCK)));
  return xor(ghash(h, aad, ct), aes.encryptBlock(counterBlock(nonce, 1)));
}

/** Returns nonce ‖ ciphertext ‖ tag. */
export function seal(key: Uint8Array, msg: Uint8Array, aad: Uint8Array = new Uint8Array(0), nonce: Uint8Array = randomBytes(NONCE)): Uint8Array {
  const aes = new Aes128(key);
  const ct = ctr(aes, nonce, msg);
  return concat(nonce, ct, tagFor(aes, nonce, aad, ct));
}

/** The message, or null if the key is wrong or a single bit was changed. Nothing is decrypted before the tag is checked. */
export function open(key: Uint8Array, box: Uint8Array, aad: Uint8Array = new Uint8Array(0)): Uint8Array | null {
  if (box.length < NONCE + TAG) return null;
  const aes = new Aes128(key);
  const nonce = box.slice(0, NONCE);
  const ct = box.slice(NONCE, box.length - TAG);
  const diff = xor(tagFor(aes, nonce, aad, ct), box.slice(box.length - TAG)).reduce((a, b) => a | b, 0);
  return diff === 0 ? ctr(aes, nonce, ct) : null;
}
