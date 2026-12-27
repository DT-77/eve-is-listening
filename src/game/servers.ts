// The four "remote services" the player attacks. Each one owns a secret key the
// player never sees; the UI only talks to them through these methods.

import { Aes128 } from "../crypto/aes";
import { fingerprint, sharedKey } from "../crypto/box";
import { bytesToLatin1, concat, latin1ToBytes, randomBytes } from "../crypto/bytes";
import { type KeyPair, exchangeKeys } from "../crypto/curve25519";
import { open, seal } from "../crypto/gcm";
import { BLOCK, PaddingError, cbcDecryptRaw, cbcEncrypt, ecbDecrypt, ecbEncrypt, pkcs7Unpad } from "../crypto/modes";

export interface Verdict {
  ok: boolean; // true = attack succeeded (role=admin / code accepted)
  status: string; // short HTTP-ish status line for the terminal
  /** What the server decrypted, shown as a debug leak so the player can learn from failures. */
  leak?: Uint8Array;
}

function parseFields(s: string, sep: string): Map<string, string> {
  const m = new Map<string, string>();
  for (const part of s.split(sep)) {
    const eq = part.indexOf("=");
    if (eq > 0) m.set(part.slice(0, eq), part.slice(eq + 1));
  }
  return m;
}

// ── Level 1: ECB cut-and-paste ───────────────────────────────────────────────
// profile = "email=<email>&uid=10&role=guest", ECB-encrypted. Blocks are
// independent, so ciphertext blocks from different profiles can be spliced.
export class EcbProfileServer {
  readonly #aes: Aes128;

  /** uid is public in Operator ("10") and a secret of unknown length in Elite. */
  readonly #uid: string;

  constructor(key: Uint8Array = randomBytes(16), uid = "10") {
    this.#aes = new Aes128(key);
    this.#uid = uid;
  }

  static profile(email: Uint8Array, uid = "10"): Uint8Array {
    const clean = email.filter((b) => b !== 0x26 && b !== 0x3d); // strip & and =
    return concat(latin1ToBytes("email="), clean, latin1ToBytes(`&uid=${uid}&role=guest`));
  }

  /** The plaintext the server would encrypt: the UI uses it for previews when the format is public. */
  plaintextFor(email: Uint8Array): Uint8Array {
    return EcbProfileServer.profile(email, this.#uid);
  }

  profileFor(email: Uint8Array): Uint8Array {
    return ecbEncrypt(this.#aes, this.plaintextFor(email));
  }

  login(token: Uint8Array): Verdict {
    if (token.length === 0 || token.length % BLOCK !== 0) {
      return { ok: false, status: "400 BAD_LENGTH" };
    }
    let pt: Uint8Array;
    try {
      pt = ecbDecrypt(this.#aes, token);
    } catch {
      return { ok: false, status: "400 BAD_PADDING" };
    }
    const role = parseFields(bytesToLatin1(pt), "&").get("role");
    return role === "admin"
      ? { ok: true, status: "200 WELCOME_ADMIN", leak: pt }
      : { ok: false, status: `403 ROLE=${role ?? "NONE"}`, leak: pt };
  }
}

// ── Level 2: CBC bit-flipping ────────────────────────────────────────────────
// cookie = "uid=1042;user=<name>;role=guest;exp=1767225600", token = IV || C.
// No MAC, so flipping a byte of C[i-1] flips the same byte of P[i].
export class CbcCookieServer {
  readonly #aes: Aes128;

  readonly #uid: string;

  constructor(key: Uint8Array = randomBytes(16), uid = "1042") {
    this.#aes = new Aes128(key);
    this.#uid = uid;
  }

  static cookie(name: Uint8Array, uid = "1042"): Uint8Array {
    const clean = name.filter((b) => b !== 0x3b && b !== 0x3d); // strip ; and =
    return concat(latin1ToBytes(`uid=${uid};user=`), clean, latin1ToBytes(";role=guest;exp=1767225600"));
  }

  plaintextFor(name: Uint8Array): Uint8Array {
    return CbcCookieServer.cookie(name, this.#uid);
  }

  issue(name: Uint8Array, iv: Uint8Array = randomBytes(16)): Uint8Array {
    return concat(iv, cbcEncrypt(this.#aes, iv, this.plaintextFor(name)));
  }

  validate(token: Uint8Array): Verdict {
    if (token.length < 2 * BLOCK || token.length % BLOCK !== 0) {
      return { ok: false, status: "400 BAD_LENGTH" };
    }
    const raw = cbcDecryptRaw(this.#aes, token.slice(0, BLOCK), token.slice(BLOCK));
    let pt: Uint8Array;
    try {
      pt = pkcs7Unpad(raw);
    } catch {
      return { ok: false, status: "500 PADDING_ERROR" };
    }
    const role = parseFields(bytesToLatin1(pt), ";").get("role");
    return role === "admin"
      ? { ok: true, status: "200 WELCOME_ADMIN", leak: pt }
      : { ok: false, status: `403 ROLE=${role ?? "NONE"}`, leak: pt };
  }
}

// ── Level 3: padding oracle ──────────────────────────────────────────────────
// The server only says whether padding was valid. That one bit, per query,
// is enough to decrypt the defuse code: "DEFUSE=<4 digits>" fits in one block.
export class PaddingOracleServer {
  readonly #aes: Aes128;
  readonly #code: string;
  readonly token: Uint8Array; // IV || C, intercepted by the player
  readonly digits: number;
  /** Operator: the code length is public, so a wrong-length entry is a free format error. Elite: it isn't. */
  readonly #lengthPublic: boolean;
  queries = 0;

  constructor(key: Uint8Array = randomBytes(16), code?: string, opts: { digits?: number; lengthPublic?: boolean } = {}) {
    this.#aes = new Aes128(key);
    this.digits = code?.length ?? opts.digits ?? 4;
    if (this.digits < 1 || this.digits > 8) throw new RangeError("digits must be 1..8");
    this.#lengthPublic = opts.lengthPublic ?? true;
    this.#code = code ?? Array.from(randomBytes(this.digits), (b) => String(b % 10)).join("");
    const iv = randomBytes(16);
    this.token = concat(iv, cbcEncrypt(this.#aes, iv, latin1ToBytes(`DEFUSE=${this.#code}`)));
  }

  /** true = padding valid. The only thing the attacker learns. */
  oracle(iv: Uint8Array, ct: Uint8Array): boolean {
    this.queries++;
    if (iv.length !== BLOCK || ct.length === 0 || ct.length % BLOCK !== 0) return false;
    try {
      pkcs7Unpad(cbcDecryptRaw(this.#aes, iv, ct));
      return true;
    } catch (e) {
      if (e instanceof PaddingError) return false;
      throw e;
    }
  }

  submitCode(code: string): Verdict {
    const c = code.trim();
    if (!/^\d{1,8}$/.test(c)) return { ok: false, status: "400 CODE_MUST_BE_DIGITS" };
    if (this.#lengthPublic && c.length !== this.digits) return { ok: false, status: `400 CODE_MUST_BE_${this.digits}_DIGITS` };
    return c === this.#code
      ? { ok: true, status: "200 DEVICE_DISARMED" }
      : { ok: false, status: "401 WRONG_CODE" };
  }
}

// ── Level 4: man in the middle ───────────────────────────────────────────────
// HQ and the device swap X25519 public keys, then talk with AES-128-GCM. Nothing is wrong with
// either of those. The mistake: neither side checks whose public key it received.
export class KeyExchangeServer {
  readonly #hq: KeyPair = exchangeKeys();
  readonly #device: KeyPair = exchangeKeys();
  readonly #pass: string = Array.from(randomBytes(4), (b) => String(b % 10)).join("");
  /** Elite: each side compares this many characters of the fingerprint. Far too few. */
  readonly checkChars: number;
  #deviceKey: Uint8Array | null = null; // the AES key the device ended up with
  /** HQ's sealed order, on the wire once the line is up. */
  order: Uint8Array | null = null;

  constructor(opts: { checkChars?: number } = {}) {
    this.checkChars = opts.checkChars ?? 0;
  }

  get hqPublic(): Uint8Array {
    return this.#hq.pub.slice();
  }

  get devicePublic(): Uint8Array {
    return this.#device.pub.slice();
  }

  #passesCheck(got: Uint8Array, real: Uint8Array): boolean {
    return fingerprint(got).slice(0, this.checkChars) === fingerprint(real).slice(0, this.checkChars);
  }

  /** Deliver a public key to each side. Whoever sits on the line decides which ones arrive. */
  connect(toHq: Uint8Array, toDevice: Uint8Array): Verdict {
    if (this.order) return { ok: false, status: "409 LINE_ALREADY_UP" };
    if (toHq.length !== 32 || toDevice.length !== 32) return { ok: false, status: "400 BAD_KEY" };
    if (!this.#passesCheck(toHq, this.#device.pub)) return { ok: false, status: "403 HQ: FINGERPRINT MISMATCH" };
    if (!this.#passesCheck(toDevice, this.#hq.pub)) return { ok: false, status: "403 DEVICE: FINGERPRINT MISMATCH" };
    let hqKey: Uint8Array;
    try {
      hqKey = sharedKey(this.#hq.priv, toHq);
      this.#deviceKey = sharedKey(this.#device.priv, toDevice);
    } catch {
      return { ok: false, status: "400 BAD_KEY" };
    }
    this.order = seal(hqKey, latin1ToBytes(`ORDER=HOLD;PASS=${this.#pass}`));
    return { ok: true, status: "200 LINE_UP" };
  }

  /** What the device does with a sealed order. Only ORDER=DISARM with today's pass number wins. */
  deliver(sealed: Uint8Array): Verdict {
    if (!this.#deviceKey) return { ok: false, status: "425 NO_KEY_YET" };
    const pt = open(this.#deviceKey, sealed);
    if (!pt) return { ok: false, status: "400 BAD_TAG" };
    const f = parseFields(bytesToLatin1(pt), ";");
    if (f.get("PASS") !== this.#pass) return { ok: false, status: "401 WRONG_PASS", leak: pt };
    return f.get("ORDER") === "DISARM"
      ? { ok: true, status: "200 DEVICE_DISARMED", leak: pt }
      : { ok: false, status: `202 ORDER=${f.get("ORDER") ?? "NONE"}, STILL ARMED`, leak: pt };
  }
}
