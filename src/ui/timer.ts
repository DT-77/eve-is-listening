/**
 * Wall-clock game clock driven by requestAnimationFrame.
 * Countdown mode (seconds given): penalties pull the deadline closer, onExpire fires at zero.
 * Stopwatch mode (seconds = null, used by Recruit): counts up, never expires, penalties do nothing.
 */
export class Countdown {
  readonly countsUp: boolean;
  #remaining: number;
  #elapsed = 0;
  #deadline = 0;
  #startedAt = 0;
  #running = false;
  #raf = 0;
  /** Countdown: ms remaining. Stopwatch: ms elapsed. */
  onTick: (ms: number) => void = () => {};
  onExpire: () => void = () => {};

  constructor(seconds: number | null) {
    this.countsUp = seconds === null;
    this.#remaining = (seconds ?? 0) * 1000;
  }

  get remainingMs(): number {
    if (this.countsUp) return Infinity;
    return this.#running ? Math.max(0, this.#deadline - performance.now()) : this.#remaining;
  }

  get elapsedMs(): number {
    return this.#running ? this.#elapsed + performance.now() - this.#startedAt : this.#elapsed;
  }

  start() {
    if (this.#running) return;
    this.#running = true;
    this.#startedAt = performance.now();
    this.#deadline = this.#startedAt + this.#remaining;
    this.#loop();
  }

  stop() {
    if (!this.#running) return;
    this.#elapsed = this.elapsedMs;
    if (!this.countsUp) this.#remaining = this.remainingMs;
    this.#running = false;
    cancelAnimationFrame(this.#raf);
  }

  penalize(seconds: number) {
    if (this.countsUp) return;
    if (this.#running) this.#deadline -= seconds * 1000;
    else this.#remaining = Math.max(0, this.#remaining - seconds * 1000);
  }

  #loop = () => {
    if (!this.#running) return;
    if (this.countsUp) {
      this.onTick(this.elapsedMs);
    } else {
      const ms = this.remainingMs;
      this.onTick(ms);
      if (ms <= 0) {
        this.#elapsed = this.elapsedMs;
        this.#running = false;
        this.#remaining = 0;
        this.onExpire();
        return;
      }
    }
    this.#raf = requestAnimationFrame(this.#loop);
  };
}
