// Difficulty tiers. Everything that changes between Recruit, Operator and Elite lives here,
// so the levels ask "what does this tier allow?" instead of checking tier names.

export type TierId = "recruit" | "operator" | "elite";

export interface Tier {
  id: TierId;
  name: string;
  tagline: string;
  /** Multiplier on each level's fuse. null = no countdown at all (a stopwatch counts up instead). */
  timeScale: number | null;
  /** Multiplier on every time penalty. 0 = mistakes are free. */
  penaltyScale: number;
  hintCost: number;
  /** Step-by-step coach that points at what to do next. */
  coach: boolean;
  /** Highlight the exact bytes or blocks the attack needs. */
  marks: boolean;
  /** Live "what will the server decrypt?" previews, computed from the public message format. */
  preview: boolean;
  /** Message format is fully public (block layout grid, known plaintext, code length). */
  publicFormat: boolean;
  /** Oracle sweep results become clickable chips. */
  hitChips: boolean;
  /** Each oracle sweep trips a rate limiter (seconds, before penaltyScale). */
  sweepCost: number;
  /** MITM-04: how many characters of a key's fingerprint the two sides compare (0 = they check nothing). */
  checkChars: number;
}

export const TIERS: Record<TierId, Tier> = {
  recruit: {
    id: "recruit",
    name: "Recruit",
    tagline: "Never touched crypto? Start here. A coach walks you through each attack, no clock, no penalties.",
    timeScale: null,
    penaltyScale: 0,
    hintCost: 0,
    coach: true,
    marks: true,
    preview: true,
    publicFormat: true,
    hitChips: true,
    sweepCost: 0,
    checkChars: 0,
  },
  operator: {
    id: "operator",
    name: "Operator",
    tagline: "The real thing. Live previews, but you work out the attack. Mistakes and hints cost time.",
    timeScale: 1,
    penaltyScale: 1,
    hintCost: 15,
    coach: false,
    marks: false,
    preview: true,
    publicFormat: true,
    hitChips: true,
    sweepCost: 0,
    checkChars: 0,
  },
  elite: {
    id: "elite",
    name: "Elite",
    tagline: "Hidden formats, no previews, a shorter fuse and double penalties. You find the block boundaries yourself.",
    timeScale: 0.625,
    penaltyScale: 2,
    hintCost: 30,
    coach: false,
    marks: false,
    preview: false,
    publicFormat: false,
    hitChips: false,
    sweepCost: 2,
    checkChars: 2,
  },
};

export const TIER_ORDER: TierId[] = ["recruit", "operator", "elite"];

export function isTierId(v: unknown): v is TierId {
  return typeof v === "string" && (TIER_ORDER as string[]).includes(v);
}

/** A random decimal string of 1..4 digits with no leading zero, e.g. "7" or "1337". */
export function randomUid(rand: () => number = Math.random): string {
  const len = 1 + Math.floor(rand() * 4);
  let s = String(1 + Math.floor(rand() * 9));
  while (s.length < len) s += String(Math.floor(rand() * 10));
  return s;
}
