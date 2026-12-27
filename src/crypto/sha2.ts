// SHA-256, SHA-512, HMAC and HKDF, written out so the lessons can use the real thing.
// Checked against Node's crypto in tests/publickey.test.ts.

import { concat } from "./bytes";

const M64 = (1n << 64n) - 1n;

function firstPrimes(n: number): bigint[] {
  const out: number[] = [];
  for (let c = 2; out.length < n; c++) if (out.every((p) => c % p !== 0)) out.push(c);
  return out.map(BigInt);
}

/** Largest r with r^k <= n. */
function root(n: bigint, k: bigint): bigint {
  let lo = 0n;
  let hi = 1n << (BigInt(n.toString(2).length) / k + 1n);
  while (lo < hi) {
    const mid = (lo + hi + 1n) >> 1n;
    if (mid ** k <= n) lo = mid;
    else hi = mid - 1n;
  }
  return lo;
}

// The standard defines its constants as the first 64 bits after the point of the square and cube roots
// of the first primes. SHA-256 uses the first 32 bits of the same numbers.
const PRIMES = firstPrimes(80);
const K512 = PRIMES.map((p) => root(p << 192n, 3n) & M64);
const H512 = PRIMES.slice(0, 8).map((p) => root(p << 128n, 2n) & M64);
const K256 = Uint32Array.from(K512.slice(0, 64), (k) => Number(k >> 32n));
const H256 = Uint32Array.from(H512, (v) => Number(v >> 32n));

/** Message + 0x80 + zeros + length in bits, filled up to whole blocks. */
function padded(msg: Uint8Array, block: number, lengthBytes: number): Uint8Array {
  const out = new Uint8Array(Math.ceil((msg.length + 1 + lengthBytes) / block) * block);
  out.set(msg);
  out[msg.length] = 0x80;
  new DataView(out.buffer).setBigUint64(out.length - 8, BigInt(msg.length) * 8n);
  return out;
}

export function sha256(msg: Uint8Array): Uint8Array {
  const data = padded(msg, 64, 8);
  const view = new DataView(data.buffer);
  const s = H256.slice();
  const w = new Uint32Array(64);
  const rr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  for (let o = 0; o < data.length; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(o + 4 * i);
    for (let i = 16; i < 64; i++) {
      const a = w[i - 15];
      const b = w[i - 2];
      w[i] = w[i - 16] + (rr(a, 7) ^ rr(a, 18) ^ (a >>> 3)) + w[i - 7] + (rr(b, 17) ^ rr(b, 19) ^ (b >>> 10));
    }
    let [a, b, c, d, e, f, g, h] = s;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i]) | 0;
      const t2 = ((rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g;
      g = f;
      f = e;
      e = (d + t1) | 0;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) | 0;
    }
    [a, b, c, d, e, f, g, h].forEach((v, i) => (s[i] += v));
  }
  const out = new Uint8Array(32);
  s.forEach((v, i) => new DataView(out.buffer).setUint32(4 * i, v));
  return out;
}

export function sha512(msg: Uint8Array): Uint8Array {
  const data = padded(msg, 128, 16);
  const view = new DataView(data.buffer);
  const s = H512.slice();
  const w = new Array<bigint>(80);
  const rr = (x: bigint, n: bigint) => (x >> n) | ((x << (64n - n)) & M64);
  for (let o = 0; o < data.length; o += 128) {
    for (let i = 0; i < 16; i++) w[i] = view.getBigUint64(o + 8 * i);
    for (let i = 16; i < 80; i++) {
      const a = w[i - 15];
      const b = w[i - 2];
      w[i] = (w[i - 16] + (rr(a, 1n) ^ rr(a, 8n) ^ (a >> 7n)) + w[i - 7] + (rr(b, 19n) ^ rr(b, 61n) ^ (b >> 6n))) & M64;
    }
    let [a, b, c, d, e, f, g, h] = s;
    for (let i = 0; i < 80; i++) {
      const t1 = h + (rr(e, 14n) ^ rr(e, 18n) ^ rr(e, 41n)) + ((e & f) ^ (~e & M64 & g)) + K512[i] + w[i];
      const t2 = (rr(a, 28n) ^ rr(a, 34n) ^ rr(a, 39n)) + ((a & b) ^ (a & c) ^ (b & c));
      h = g;
      g = f;
      f = e;
      e = (d + t1) & M64;
      d = c;
      c = b;
      b = a;
      a = (t1 + t2) & M64;
    }
    [a, b, c, d, e, f, g, h].forEach((v, i) => (s[i] = (s[i] + v) & M64));
  }
  const out = new Uint8Array(64);
  s.forEach((v, i) => new DataView(out.buffer).setBigUint64(8 * i, v));
  return out;
}

export function hmacSha256(key: Uint8Array, msg: Uint8Array): Uint8Array {
  const k = new Uint8Array(64);
  k.set(key.length > 64 ? sha256(key) : key);
  return sha256(
    concat(
      k.map((v) => v ^ 0x5c),
      sha256(concat(k.map((v) => v ^ 0x36), msg)),
    ),
  );
}

/** HKDF (RFC 5869): turns a shared secret into keys that are safe to use. */
export function hkdf(secret: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  const prk = hmacSha256(salt.length ? salt : new Uint8Array(32), secret);
  let t: Uint8Array = new Uint8Array(0);
  let out: Uint8Array = new Uint8Array(0);
  for (let i = 1; out.length < length; i++) {
    t = hmacSha256(prk, concat(t, info, Uint8Array.of(i)));
    out = concat(out, t);
  }
  return out.slice(0, length);
}
