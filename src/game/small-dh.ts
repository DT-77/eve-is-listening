// Diffie-Hellman with numbers small enough to follow by hand (lesson 3).
// 1019 is prime and 2 reaches every number from 1 to 1018, so each secret gives a different public number.

export const P = 1019;
export const G = 2;

export function powMod(b: number, e: number, m: number = P): number {
  let r = 1;
  for (b %= m; e > 0; e = Math.floor(e / 2), b = (b * b) % m) if (e % 2) r = (r * b) % m;
  return r;
}

/** What Eve does: try 1, 2, 3 … until the public number fits. */
export function crack(pub: number): { secret: number; tries: number } {
  for (let s = 1; s < P; s++) if (powMod(G, s) === pub) return { secret: s, tries: s };
  throw new RangeError(`${pub} is not a public number`);
}
