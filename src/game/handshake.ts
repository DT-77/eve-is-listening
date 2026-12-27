// Lesson 6: a shortened TLS 1.3 handshake that really runs. Eve can listen, or sit in the middle.

import { sharedKey } from "../crypto/box";
import { concat, latin1ToBytes } from "../crypto/bytes";
import { type Cert, type Problem, type Roots, issue, problems } from "../crypto/cert";
import { exchangeKeys, sign, signingKeys, verify } from "../crypto/curve25519";
import { open, seal } from "../crypto/gcm";

export type EveMode = "listens" | "own-cert" | "copied-cert";

export interface HandshakeRun {
  browserPub: Uint8Array;
  sitePub: Uint8Array;
  /** The site key that reached the browser: Eve's, if she swapped it. */
  gotPub: Uint8Array;
  cert: Cert;
  certProblems: Problem[];
  /** Did the owner of the certificate sign exactly the keys this browser saw? */
  signatureOk: boolean;
  accepted: boolean;
  request: string;
  /** The first request as it goes over the line. null = the browser hung up and sent nothing. */
  sealed: Uint8Array | null;
  /** What Eve can read of it. */
  eveReads: string | null;
  siteReads: string | null;
}

const PURPOSE = "tls lesson";
const text = (b: Uint8Array | null) => (b ? String.fromCharCode(...b) : null);

export function runHandshake(eve: EveMode, site = "shop.example", now: number = Date.now()): HandshakeRun {
  const day = 86_400_000;
  const ca = signingKeys();
  const roots: Roots = new Map([["North Root", ca.pub]]);
  const siteId = signingKeys();
  const realCert = issue(ca, { site, pub: siteId.pub, from: now - 30 * day, until: now + 60 * day, issuer: "North Root" });

  const browser = exchangeKeys();
  const server = exchangeKeys();
  const middle = exchangeKeys();
  const swapped = eve !== "listens";
  const gotPub = swapped ? middle.pub : server.pub; // what the browser receives
  const siteGot = swapped ? middle.pub : browser.pub; // what the site receives

  // The site signs both one-time keys as it saw them.
  const siteSig = sign(siteId, concat(siteGot, server.pub));
  let cert = realCert;
  let sig = siteSig; // Eve can copy this, but it covers other keys than the browser's
  if (eve === "own-cert") {
    const eveId = signingKeys();
    cert = issue(signingKeys(), { site, pub: eveId.pub, from: now - day, until: now + 60 * day, issuer: "Eve's Certs" });
    sig = sign(eveId, concat(browser.pub, gotPub));
  }

  const certProblems = problems(cert, site, now, roots);
  const signatureOk = verify(cert.pub, concat(browser.pub, gotPub), sig);
  const accepted = certProblems.length === 0 && signatureOk;

  const request = "GET /cart  card=4000-0000-0000-0002";
  const sealed = accepted ? seal(sharedKey(browser.priv, gotPub, PURPOSE), latin1ToBytes(request)) : null;
  return {
    browserPub: browser.pub,
    sitePub: server.pub,
    gotPub,
    cert,
    certProblems,
    signatureOk,
    accepted,
    request,
    sealed,
    eveReads: sealed && text(open(sharedKey(middle.priv, browser.pub, PURPOSE), sealed)),
    siteReads: sealed && text(open(sharedKey(server.priv, siteGot, PURPOSE), sealed)),
  };
}
