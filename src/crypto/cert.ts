// A small certificate: who, which public key, valid until when, and who vouches for it.
// Real ones (X.509) hold more, but a browser asks the same questions.

import { latin1ToBytes, toHex } from "./bytes";
import { type KeyPair, sign, verify } from "./curve25519";

export interface CertBody {
  site: string;
  pub: Uint8Array;
  from: number; // ms since 1970
  until: number;
  issuer: string;
}

export interface Cert extends CertBody {
  sig: Uint8Array;
}

/** The names and public keys a browser trusts from the start. */
export type Roots = Map<string, Uint8Array>;

function certBytes(c: CertBody): Uint8Array {
  return latin1ToBytes(JSON.stringify([c.site, toHex(c.pub), c.from, c.until, c.issuer]));
}

export function issue(ca: KeyPair, body: CertBody): Cert {
  return { ...body, sig: sign(ca, certBytes(body)) };
}

export type Problem = "name" | "date" | "issuer" | "signature";

/** Every reason not to trust this certificate for this site. Empty = trust it. */
export function problems(c: Cert, site: string, now: number, roots: Roots): Problem[] {
  const out: Problem[] = [];
  if (c.site !== site) out.push("name");
  if (now < c.from || now > c.until) out.push("date");
  const root = roots.get(c.issuer);
  if (!root) out.push("issuer");
  else if (!verify(root, certBytes(c), c.sig)) out.push("signature");
  return out;
}
