// Lesson 5: five certificates for the same website, one good and four bad.

import { type KeyPair, signingKeys } from "../crypto/curve25519";
import { type Cert, type Problem, type Roots, issue, problems } from "../crypto/cert";

export const SITE = "bank.example";
const DAY = 86_400_000;

export interface QuizCard {
  cert: Cert;
  problem: Problem | null;
  why: string;
}

export interface Quiz {
  roots: Roots;
  now: number;
  cards: QuizCard[];
}

function shuffle<T>(xs: T[]): T[] {
  for (let i = xs.length - 1; i > 0; i--) {
    const j = Math.floor(Math.random() * (i + 1));
    [xs[i], xs[j]] = [xs[j], xs[i]];
  }
  return xs;
}

export function makeQuiz(now: number = Date.now()): Quiz {
  const north: KeyPair = signingKeys();
  const harbor: KeyPair = signingKeys();
  const roots: Roots = new Map([
    ["North Root", north.pub],
    ["Harbor Root", harbor.pub],
  ]);
  const real = signingKeys().pub;
  const eve = signingKeys().pub;
  const from = now - 40 * DAY;
  const until = now + 50 * DAY;
  const body = { site: SITE, pub: real, from, until, issuer: "North Root" };
  const cards: QuizCard[] = [
    { cert: issue(north, body), problem: null, why: "Right name, right dates, a trusted signer, and the signature fits." },
    {
      cert: issue(harbor, { ...body, site: "bank.example.secure-login.test", pub: eve, issuer: "Harbor Root" }),
      problem: "name",
      why: "It's a real certificate, but for another website. The name starts with bank.example and ends somewhere else, and the end is what counts.",
    },
    {
      cert: issue(harbor, { ...body, from: now - 120 * DAY, until: now - 9 * DAY, issuer: "Harbor Root" }),
      problem: "date",
      why: "It has expired. Old certificates are refused because their keys may have been stolen or replaced since.",
    },
    {
      cert: issue(signingKeys(), { ...body, pub: eve, issuer: "Quick Certs" }),
      problem: "issuer",
      why: "Anyone can sign a certificate. This signer isn't on the browser's list, so its word is worth nothing.",
    },
    {
      cert: { ...issue(north, body), pub: eve },
      problem: "signature",
      why: "Someone put another public key into a real certificate. Everything you can read looks right. Only the signature check notices.",
    },
  ];
  return { roots, now, cards: shuffle(cards) };
}

export const judge = (q: Quiz, c: Cert): Problem[] => problems(c, SITE, q.now, q.roots);
