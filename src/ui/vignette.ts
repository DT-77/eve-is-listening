import { s, still } from "./motion";

// One small picture per level that acts the attack out. It plays once when it comes into view,
// and again when you point at the card. At rest it shows the moment before the attack.

type Play = () => Animation[];
const EASE = "cubic-bezier(.5,0,.2,1)";
const box = (x: number, cls: string, label = "") => {
  const g = s("g", { class: `v-cell ${cls}` }, s("rect", { x: 0, y: 0, width: 26, height: 26, rx: 3 }), s("text", { x: 13, y: 18 }, label));
  const outer = s("g", { transform: `translate(${x} 17)` }, g);
  return { outer, g, text: g.lastElementChild as SVGElement };
};
const slide = (el: Element, frames: Keyframe[], delay: number, duration: number) => el.animate(frames, { delay, duration, easing: EASE, fill: "both" });

/** Equal blocks look equal, and one can be cut out and put somewhere else. */
function ecb(root: SVGElement): Play {
  const row = ["a", "b", "c", "b", "d"].map((k, i) => box(i * 34, `k-${k}`));
  root.append(...row.map((r) => r.outer));
  const copy = box(68, "k-c lifted");
  root.append(copy.outer);
  return () => [
    slide(copy.g, [{ transform: "none" }, { transform: "translate(0px,-13px)", offset: 0.25 }, { transform: "translate(68px,-13px)", offset: 0.75 }, { transform: "translate(68px,0px)" }], 150, 1300),
    slide(row[4].g, [{ transform: "none", opacity: 1 }, { transform: "translate(0px,14px)", opacity: 0 }], 750, 450),
  ];
}

/** Bits flipped in one block change the letters of the next. */
function cbc(root: SVGElement): Play {
  const [from, to] = ["guest", "admin"];
  const cells = [...from].map((c, i) => box(i * 34, "k-p", c));
  root.append(...cells.map((c) => c.outer));
  const next = [...to].map((c, i) => {
    const t = s("text", { x: 13, y: 18, class: "v-new", opacity: 0 }, c);
    cells[i].g.append(t);
    return t;
  });
  return () =>
    cells.flatMap((c, i) => {
      const o = { delay: 200 + i * 170, duration: 360, easing: "ease-in-out", fill: "both" as const };
      return [
        c.g.animate([{ transform: "none" }, { transform: "translate(0px,-8px)" }, { transform: "none" }], o),
        c.text.animate([{ opacity: 1 }, { opacity: 0, offset: 0.5 }, { opacity: 0 }], o),
        next[i].animate([{ opacity: 0 }, { opacity: 0, offset: 0.5 }, { opacity: 1 }], o),
      ];
    });
}

/** The answers "wrong, wrong, right" give the secret away from the back to the front. */
function oracle(root: SVGElement): Play {
  const code = "40718";
  const cells = [...code].map((_, i) => box(i * 34, "k-n", "?"));
  root.append(...cells.map((c) => c.outer));
  const found = cells.map((c, i) => {
    const g = s("g", { opacity: 0 }, s("rect", { x: 0, y: 0, width: 26, height: 26, rx: 3, class: "v-found" }), s("text", { x: 13, y: 18, class: "v-on" }, code[i]));
    c.g.append(g);
    return g;
  });
  return () =>
    found.flatMap((g, i) => {
      const delay = 200 + (code.length - 1 - i) * 270;
      return [
        cells[i].g.animate([{ transform: "none" }, { transform: "translate(-2px,0px)" }, { transform: "translate(2px,0px)" }, { transform: "translate(-2px,0px)" }, { transform: "none" }], { delay, duration: 200, fill: "both" }),
        g.animate([{ opacity: 0 }, { opacity: 1 }], { delay: delay + 200, duration: 90, fill: "both" }),
      ];
    });
}

/** Both sides send a key. Both get yours. */
function mitm(root: SVGElement): Play {
  const y = 30;
  const node = (x: number, cls: string, label: string, w: number) => s("g", { class: `v-node ${cls}` }, s("rect", { x: x - w / 2, y: 17, width: w, height: 26, rx: 13 }), s("text", { x, y: 35 }, label));
  root.append(s("path", { d: `M20 ${y}H142`, class: "v-line" }));
  const key = (x: number, cls: string) => {
    const g = s("g", { class: `v-key ${cls}` }, s("circle", { cx: 0, cy: 0, r: 4.5 }), s("path", { d: "M4.5 0H15M10.5 0V5M15 0V4" }));
    root.append(s("g", { transform: `translate(${x} ${y - 22})` }, g));
    return g;
  };
  const own = [key(22, "theirs"), key(130, "theirs")];
  const mine = [key(76, "yours"), key(76, "yours")];
  mine.forEach((k) => k.setAttribute("opacity", "0"));
  root.append(node(15, "", "HQ", 30), node(81, "you", "YOU", 42), node(148, "", "B7", 30));
  return () => [
    slide(own[0], [{ transform: "none", opacity: 1 }, { transform: "translate(50px,0px)", opacity: 1, offset: 0.9 }, { transform: "translate(50px,0px)", opacity: 0 }], 150, 700),
    slide(own[1], [{ transform: "none", opacity: 1 }, { transform: "translate(-50px,0px)", opacity: 1, offset: 0.9 }, { transform: "translate(-50px,0px)", opacity: 0 }], 150, 700),
    slide(mine[0], [{ transform: "none", opacity: 0 }, { transform: "none", opacity: 1, offset: 0.1 }, { transform: "translate(-56px,0px)", opacity: 1 }], 900, 750),
    slide(mine[1], [{ transform: "none", opacity: 0 }, { transform: "none", opacity: 1, offset: 0.1 }, { transform: "translate(56px,0px)", opacity: 1 }], 900, 750),
  ];
}

const PICTURES: Record<string, (root: SVGElement) => Play> = { "ecb-cut-paste": ecb, "cbc-bitflip": cbc, "padding-oracle": oracle, "man-in-the-middle": mitm };
export const hasPicture = (id: string) => id in PICTURES;

/** The picture for a level, and the function that plays it. */
export function vignette(id: string): { el: SVGElement; play: () => void } {
  const el = s("svg", { viewBox: "0 0 163 48", class: "vignette", "aria-hidden": "true" });
  const make = PICTURES[id]?.(el);
  let running: Animation[] = [];
  const play = () => {
    if (!make || still() || running.some((a) => a.playState === "running")) return;
    running.forEach((a) => a.cancel());
    running = make();
  };
  const seen = new IntersectionObserver(
    (list) => {
      if (!list.some((e) => e.isIntersecting)) return;
      seen.disconnect();
      play();
    },
    { threshold: 1 },
  );
  seen.observe(el);
  return { el, play };
}
