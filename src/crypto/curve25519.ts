// The two public-key tools behind most of today's web:
//   X25519  (RFC 7748) agrees on a shared secret in the open,
//   Ed25519 (RFC 8032) signs.
// Written with BigInt to be read, not to be fast or safe against timing attacks. Don't use it for real secrets.

import { concat, randomBytes } from "./bytes";
import { sha512 } from "./sha2";

const P = 2n ** 255n - 19n;
const L = 2n ** 252n + 27742317777372353535851937790883648493n; // order of the Ed25519 base point

const mod = (n: bigint, m: bigint = P) => ((n % m) + m) % m;

function pow(b: bigint, e: bigint, m: bigint = P): bigint {
  let r = 1n;
  for (b = mod(b, m); e > 0n; e >>= 1n, b = (b * b) % m) if (e & 1n) r = (r * b) % m;
  return r;
}

const inv = (n: bigint) => pow(n, P - 2n);

const fromLe = (b: Uint8Array) => b.reduceRight((n, v) => (n << 8n) | BigInt(v), 0n);

function toLe(n: bigint): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++, n >>= 8n) out[i] = Number(n & 0xffn);
  return out;
}

function clamp(b: Uint8Array): bigint {
  const c = b.slice(0, 32);
  c[0] &= 248;
  c[31] = (c[31] & 127) | 64;
  return fromLe(c);
}

export interface KeyPair {
  priv: Uint8Array;
  pub: Uint8Array;
}

// ── X25519 ───────────────────────────────────────────────────────────────────
const NINE = toLe(9n);

/** Mix a private key with a public key. Montgomery ladder, straight from RFC 7748. */
export function x25519(priv: Uint8Array, pub: Uint8Array): Uint8Array {
  const k = clamp(priv);
  const x1 = mod(fromLe(pub) & ((1n << 255n) - 1n));
  let [x2, z2, x3, z3] = [1n, 0n, x1, 1n];
  for (let t = 254n; t >= 0n; t--) {
    const bit = (k >> t) & 1n;
    if (bit) [x2, z2, x3, z3] = [x3, z3, x2, z2];
    const a = x2 + z2;
    const b = x2 - z2;
    const aa = (a * a) % P;
    const bb = (b * b) % P;
    const e = aa - bb;
    const da = ((x3 - z3) * a) % P;
    const cb = ((x3 + z3) * b) % P;
    x3 = (da + cb) ** 2n % P;
    z3 = (x1 * ((da - cb) ** 2n % P)) % P;
    x2 = (aa * bb) % P;
    z2 = (e * (aa + 121665n * e)) % P;
    if (bit) [x2, z2, x3, z3] = [x3, z3, x2, z2];
  }
  return toLe(mod(x2 * inv(z2)));
}

export function exchangeKeys(priv: Uint8Array = randomBytes(32)): KeyPair {
  return { priv, pub: x25519(priv, NINE) };
}

// ── Ed25519 ──────────────────────────────────────────────────────────────────
type Point = [x: bigint, y: bigint, z: bigint, t: bigint];

const D = mod(-121665n * inv(121666n));
const SQRT_M1 = pow(2n, (P - 1n) / 4n);

function add(a: Point, b: Point): Point {
  const s = (a[1] - a[0]) * (b[1] - b[0]);
  const t = (a[1] + a[0]) * (b[1] + b[0]);
  const c = ((2n * a[3] * b[3]) % P) * D;
  const d = 2n * a[2] * b[2];
  const [e, f, g, h] = [mod(t - s), mod(d - c), mod(d + c), mod(t + s)];
  return [(e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P];
}

function times(k: bigint, p: Point): Point {
  let r: Point = [0n, 1n, 1n, 0n];
  for (; k > 0n; k >>= 1n, p = add(p, p)) if (k & 1n) r = add(r, p);
  return r;
}

function pack([x, y, z]: Point): Uint8Array {
  const zi = inv(z);
  return toLe(mod(y * zi) | ((mod(x * zi) & 1n) << 255n));
}

/** null when the bytes aren't a point on the curve. */
function unpack(b: Uint8Array): Point | null {
  if (b.length !== 32) return null;
  const n = fromLe(b);
  const sign = n >> 255n;
  const y = n & ((1n << 255n) - 1n);
  if (y >= P) return null;
  const x2 = mod((y * y - 1n) * inv(D * y * y + 1n));
  let x = pow(x2, (P + 3n) / 8n);
  if (mod(x * x - x2) !== 0n) x = (x * SQRT_M1) % P;
  if (mod(x * x - x2) !== 0n || (x === 0n && sign)) return null;
  if ((x & 1n) !== sign) x = P - x;
  return [x, y, 1n, (x * y) % P];
}

const BASE = unpack(toLe(mod(4n * inv(5n))))!;

export function signingKeys(priv: Uint8Array = randomBytes(32)): KeyPair {
  return { priv, pub: pack(times(clamp(sha512(priv)), BASE)) };
}

export function sign(keys: KeyPair, msg: Uint8Array): Uint8Array {
  const h = sha512(keys.priv);
  const r = fromLe(sha512(concat(h.slice(32), msg))) % L;
  const R = pack(times(r, BASE));
  const k = fromLe(sha512(concat(R, keys.pub, msg))) % L;
  return concat(R, toLe((r + k * clamp(h)) % L));
}

export function verify(pub: Uint8Array, msg: Uint8Array, sig: Uint8Array): boolean {
  if (sig.length !== 64) return false;
  const A = unpack(pub);
  const s = fromLe(sig.slice(32));
  if (!A || !unpack(sig.slice(0, 32)) || s >= L) return false;
  const k = fromLe(sha512(concat(sig.slice(0, 32), pub, msg))) % L;
  const neg: Point = [mod(-A[0]), A[1], 1n, mod(-A[3])];
  const R = pack(add(times(s, BASE), times(k, neg)));
  return R.every((v, i) => v === sig[i]);
}
