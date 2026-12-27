// How the pieces fit together in real life: public-key maths agrees on a key, AES protects the message.

import { concat, latin1ToBytes, toHex } from "./bytes";
import { type KeyPair, exchangeKeys, x25519 } from "./curve25519";
import { open, seal } from "./gcm";
import { hkdf, sha256 } from "./sha2";

/** Thrown for "public keys" that force a secret everyone can guess (all zeros). */
export class WeakKeyError extends Error {
  constructor() {
    super("that public key gives a secret everyone can guess");
    this.name = "WeakKeyError";
  }
}

/** X25519 + HKDF: the AES key two sides share after swapping public keys. */
export function sharedKey(priv: Uint8Array, pub: Uint8Array, purpose = "eve-is-listening link"): Uint8Array {
  const secret = x25519(priv, pub);
  if (secret.every((v) => v === 0)) throw new WeakKeyError();
  return hkdf(secret, new Uint8Array(0), latin1ToBytes(purpose), 16);
}

/** Lock a message so only the owner of `pub` can open it: one-time public key ‖ sealed message. */
export function lockFor(pub: Uint8Array, msg: Uint8Array): Uint8Array {
  const once: KeyPair = exchangeKeys();
  return concat(once.pub, seal(sharedKey(once.priv, pub, "eve-is-listening box"), msg, concat(once.pub, pub)));
}

export function unlockWith(keys: KeyPair, box: Uint8Array): Uint8Array | null {
  if (box.length < 32) return null;
  const once = box.slice(0, 32);
  try {
    return open(sharedKey(keys.priv, once, "eve-is-listening box"), box.slice(32), concat(once, keys.pub));
  } catch {
    return null;
  }
}

/** Short name for a public key that people can compare. */
export function fingerprint(pub: Uint8Array): string {
  return toHex(sha256(pub));
}
