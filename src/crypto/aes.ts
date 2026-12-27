// AES-128 block cipher (FIPS-197), written out by hand so every step is visible.
// Educational: correct, but not constant-time. Never use this for real secrets.

const SBOX = new Uint8Array(256);
const INV_SBOX = new Uint8Array(256);

const rotl8 = (x: number, s: number) => ((x << s) | (x >>> (8 - s))) & 0xff;
const xtime = (b: number) => ((b << 1) ^ (b & 0x80 ? 0x1b : 0)) & 0xff;

function gmul(a: number, b: number): number {
  let p = 0;
  while (b) {
    if (b & 1) p ^= a;
    a = xtime(a);
    b >>>= 1;
  }
  return p;
}

// Build the S-box from the multiplicative inverse in GF(2^8) + affine transform.
(() => {
  let p = 1;
  let q = 1;
  do {
    p = (p ^ ((p << 1) & 0xff) ^ (p & 0x80 ? 0x1b : 0)) & 0xff; // p *= 3
    q ^= q << 1;
    q ^= q << 2;
    q ^= q << 4;
    q &= 0xff;
    if (q & 0x80) q ^= 0x09; // q /= 3
    const x = q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4);
    SBOX[p] = (x ^ 0x63) & 0xff;
  } while (p !== 1);
  SBOX[0] = 0x63;
  for (let i = 0; i < 256; i++) INV_SBOX[SBOX[i]] = i;
})();

function expandKey(key: Uint8Array): Uint8Array {
  if (key.length !== 16) throw new Error(`AES-128 needs a 16-byte key, got ${key.length}`);
  const w = new Uint8Array(176);
  w.set(key);
  let rcon = 1;
  for (let i = 16; i < 176; i += 4) {
    let t0 = w[i - 4], t1 = w[i - 3], t2 = w[i - 2], t3 = w[i - 1];
    if (i % 16 === 0) {
      const tmp = t0; // RotWord + SubWord + Rcon
      t0 = SBOX[t1] ^ rcon;
      t1 = SBOX[t2];
      t2 = SBOX[t3];
      t3 = SBOX[tmp];
      rcon = xtime(rcon);
    }
    w[i] = w[i - 16] ^ t0;
    w[i + 1] = w[i - 15] ^ t1;
    w[i + 2] = w[i - 14] ^ t2;
    w[i + 3] = w[i - 13] ^ t3;
  }
  return w;
}

// State layout: s[row + 4*col], which matches the input byte order directly.
function addRoundKey(s: Uint8Array, rk: Uint8Array, round: number) {
  const o = round * 16;
  for (let i = 0; i < 16; i++) s[i] ^= rk[o + i];
}

function subBytes(s: Uint8Array, box: Uint8Array) {
  for (let i = 0; i < 16; i++) s[i] = box[s[i]];
}

function shiftRows(s: Uint8Array, inverse: boolean) {
  const t = s.slice();
  for (let r = 1; r < 4; r++) {
    for (let c = 0; c < 4; c++) {
      const from = inverse ? (c - r + 4) % 4 : (c + r) % 4;
      s[r + 4 * c] = t[r + 4 * from];
    }
  }
}

function mixColumns(s: Uint8Array, inverse: boolean) {
  for (let c = 0; c < 4; c++) {
    const i = 4 * c;
    const a0 = s[i], a1 = s[i + 1], a2 = s[i + 2], a3 = s[i + 3];
    if (!inverse) {
      s[i] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
      s[i + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
      s[i + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
      s[i + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
    } else {
      s[i] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
      s[i + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
      s[i + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
      s[i + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
    }
  }
}

export class Aes128 {
  readonly #rk: Uint8Array;

  constructor(key: Uint8Array) {
    this.#rk = expandKey(key);
  }

  encryptBlock(block: Uint8Array): Uint8Array {
    if (block.length !== 16) throw new Error("AES block must be 16 bytes");
    const s = block.slice();
    addRoundKey(s, this.#rk, 0);
    for (let round = 1; round < 10; round++) {
      subBytes(s, SBOX);
      shiftRows(s, false);
      mixColumns(s, false);
      addRoundKey(s, this.#rk, round);
    }
    subBytes(s, SBOX);
    shiftRows(s, false);
    addRoundKey(s, this.#rk, 10);
    return s;
  }

  decryptBlock(block: Uint8Array): Uint8Array {
    if (block.length !== 16) throw new Error("AES block must be 16 bytes");
    const s = block.slice();
    addRoundKey(s, this.#rk, 10);
    for (let round = 9; round > 0; round--) {
      shiftRows(s, true);
      subBytes(s, INV_SBOX);
      addRoundKey(s, this.#rk, round);
      mixColumns(s, true);
    }
    shiftRows(s, true);
    subBytes(s, INV_SBOX);
    addRoundKey(s, this.#rk, 0);
    return s;
  }
}
