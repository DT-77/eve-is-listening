import type { CoachStep } from "../ui/coach";
import type { Terminal } from "../ui/terminal";
import type { Tier } from "./tiers";

export interface LevelContext {
  term: Terminal;
  tier: Tier;
  /** Subtract time and log why. Pass the Operator cost: the tier scales it (Recruit: free, Elite: double). */
  penalize(seconds: number, why: string): void;
  win(stats?: Record<string, string | number>): void;
  /** Recruit only: show this step-by-step coach. Returns a function that re-checks the steps
   *  (call it after async work such as a sweep; clicks and edits re-check automatically). */
  coach(steps: CoachStep[]): () => void;
  sound(name: "click" | "ok" | "bad"): void;
}

export interface LevelDef {
  id: string; // stable key for saved best times
  code: string; // shown in the UI, e.g. "ECB-01"
  title: string;
  attack: string; // one-line name of the technique
  seconds: number; // Operator fuse; the tier scales it
  briefing: (t: Tier) => string; // HTML
  hints: (t: Tier) => string[]; // HTML, revealed one at a time for a time cost
  lesson: string; // shown after a win or a detonation
  /** Hide the XOR scratchpad on levels that don't need it. */
  noXor?: boolean;
  /** May return a function that stops background work when the player leaves. */
  mount(root: HTMLElement, ctx: LevelContext): void | (() => void);
}
