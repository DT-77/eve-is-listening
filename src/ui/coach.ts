import { h } from "./dom";

export interface CoachStep {
  /** HTML. Written by us, never from player input. */
  text: string;
  /** Element to spotlight while this step is active. */
  target?: () => Element | null | undefined;
  /** True once the player has done this step (should stay true as they progress). */
  done?: () => boolean;
  /** Show a NEXT button: the step is done once pressed (or once done() is true). */
  ack?: boolean;
  /** Optional "show me" shortcut for players who are stuck. */
  action?: { label: string; run: () => void };
}

/**
 * Recruit-mode coach: shows the first unfinished step and spotlights its target.
 * It re-checks itself after any click or edit inside the level, so levels rarely need to call refresh().
 */
export class Coach {
  readonly el: HTMLElement;
  readonly #steps: CoachStep[];
  readonly #acked = new Set<number>();
  #current = -1;
  #spot: Element | null = null;
  #queued = false;

  constructor(steps: CoachStep[], watch: HTMLElement) {
    this.#steps = steps;
    this.el = h("section", { class: "coach", "aria-live": "polite" });
    for (const ev of ["click", "input", "change", "keyup"]) watch.addEventListener(ev, () => this.refresh());
  }

  /** Re-evaluate on the next tick, after the level has updated its own state. */
  refresh() {
    if (this.#queued) return;
    this.#queued = true;
    setTimeout(() => {
      this.#queued = false;
      this.#render();
    }, 0);
  }

  #isDone(i: number): boolean {
    const s = this.#steps[i];
    return this.#acked.has(i) || (s.done?.() ?? false);
  }

  #render() {
    let i = 0;
    while (i < this.#steps.length && this.#isDone(i)) i++;
    const step = this.#steps[i];
    const target = step?.target?.() ?? null;
    if (i === this.#current && target === this.#spot) return;
    const moved = i !== this.#current;
    this.#current = i;

    this.#spot?.classList.remove("coach-spot");
    this.#spot = target;
    target?.classList.add("coach-spot");
    if (moved && target instanceof HTMLElement) {
      const r = target.getBoundingClientRect();
      if (r.top < 0 || r.bottom > innerHeight) target.scrollIntoView({ block: "center", behavior: "smooth" });
    }

    if (!step) {
      this.el.replaceChildren(h("header", { class: "coach-head" }, "coach"), h("p", {}, "You've done every step. Nice work."));
      return;
    }
    const body = h("p", { class: "coach-text" });
    body.innerHTML = step.text;
    const buttons = h("div", { class: "row" });
    if (step.action) {
      const a = step.action;
      buttons.append(h("button", { class: "btn ghost small", onclick: () => (a.run(), this.refresh()) }, a.label));
    }
    if (step.ack) {
      buttons.append(h("button", { class: "btn small", onclick: () => (this.#acked.add(i), this.refresh()) }, "GOT IT ▸"));
    }
    const dots = h(
      "span",
      { class: "coach-dots", role: "img", "aria-label": `step ${i + 1} of ${this.#steps.length}` },
      ...this.#steps.map((_, k) => h("i", { class: k < i ? "done" : k === i ? "now" : "" })),
    );
    this.el.replaceChildren(
      h("header", { class: "coach-head" }, `coach · step ${i + 1}/${this.#steps.length}`, dots),
      body,
      ...(buttons.childElementCount ? [buttons] : []),
    );
    this.el.classList.remove("coach-new");
    void this.el.offsetWidth;
    this.el.classList.add("coach-new");
  }

  destroy() {
    this.#spot?.classList.remove("coach-spot");
  }
}
