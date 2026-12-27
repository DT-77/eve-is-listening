import "./style.css";
import { LEVELS } from "./game/levels";
import { TIERS, TIER_ORDER, type Tier, type TierId, isTierId } from "./game/tiers";
import type { LevelDef } from "./game/types";
import { Coach, type CoachStep } from "./ui/coach";
import { fmtTime, h, store } from "./ui/dom";
import { hero } from "./ui/hero";
import { LESSONS, lessons, lessonsDone } from "./ui/lessons";
import { primer } from "./ui/primer";
import { sfx } from "./ui/sfx";
import { Terminal } from "./ui/terminal";
import { Countdown } from "./ui/timer";
import { hasPicture, vignette } from "./ui/vignette";
import { xorCalc } from "./ui/xorcalc";

const app = document.querySelector<HTMLDivElement>("#app")!;
const BEST_KEY = "eve.best.v2";
const OLD_BEST_KEY = "eve.best"; // v1: Operator only, ms left
const TIER_KEY = "eve.tier";

/** "level-id@tier" → ms. Recruit stores time taken (lower is better), the others time left (higher is better). */
type Best = Record<string, number>;
let teardown: () => void = () => {};
const savedTier = store.get<unknown>(TIER_KEY, "");
let tier: Tier = TIERS[isTierId(savedTier) ? savedTier : "recruit"];

const fuseMs = (lv: LevelDef, t: Tier) => (t.timeScale === null ? null : Math.round(lv.seconds * t.timeScale) * 1000);
const bestKey = (lv: LevelDef, t: Tier) => `${lv.id}@${t.id}`;
const better = (t: Tier, a: number, b: number | undefined) => b === undefined || (t.timeScale === null ? a < b : a > b);

/** Saved bests come from localStorage, which the player can edit: keep only sane numbers. */
function loadBest(): Best {
  const raw = store.get<unknown>(BEST_KEY, null) ?? migrateV1();
  const best: Best = {};
  if (!raw || typeof raw !== "object") return best;
  for (const lv of LEVELS) {
    for (const id of TIER_ORDER) {
      const t = TIERS[id];
      const v = (raw as Record<string, unknown>)[bestKey(lv, t)];
      const max = fuseMs(lv, t) ?? 24 * 3600 * 1000;
      if (typeof v === "number" && Number.isFinite(v) && v > 0 && v <= max) best[bestKey(lv, t)] = v;
    }
  }
  return best;
}

function migrateV1(): Best {
  const old = store.get<unknown>(OLD_BEST_KEY, null);
  const out: Best = {};
  if (old && typeof old === "object") {
    for (const lv of LEVELS) {
      const v = (old as Record<string, unknown>)[lv.id];
      if (typeof v === "number") out[`${lv.id}@operator`] = v;
    }
  }
  return out;
}

function setTier(id: TierId) {
  tier = TIERS[id];
  store.set(TIER_KEY, id);
}

function soundToggle() {
  const btn = h("button", { class: "btn ghost small sound", "aria-pressed": String(sfx.enabled) }, sfx.enabled ? "♪ SOUND ON" : "♪ SOUND OFF");
  btn.addEventListener("click", () => {
    sfx.set(!sfx.enabled);
    btn.textContent = sfx.enabled ? "♪ SOUND ON" : "♪ SOUND OFF";
    btn.setAttribute("aria-pressed", String(sfx.enabled));
  });
  return btn;
}

function showTitle() {
  teardown();
  teardown = () => {};
  window.scrollTo(0, 0);
  const best = loadBest();
  const learned = lessonsDone().size;
  const levelGrid = h("div", { class: "level-grid" });
  const tierRow = h("div", { class: "tier-row", role: "radiogroup", "aria-label": "difficulty" });
  const tierInfo = h("p", { class: "tier-info" });

  const pictures = LEVELS.map((lv) => (hasPicture(lv.id) ? vignette(lv.id) : null));

  const renderTiers = () => {
    tierRow.replaceChildren(
      ...TIER_ORDER.map((id) =>
        h(
          "button",
          {
            class: `tier tier-${id}${tier.id === id ? " on" : ""}`,
            role: "radio",
            "aria-checked": String(tier.id === id),
            onclick: () => {
              setTier(id);
              sfx.play("click");
              renderTiers();
            },
          },
          TIERS[id].name,
        ),
      ),
    );
    tierInfo.textContent = tier.tagline;
    levelGrid.replaceChildren(
      ...LEVELS.map((lv, i) => {
        const b = best[bestKey(lv, tier)];
        const fuse = fuseMs(lv, tier);
        const line =
          b !== undefined
            ? fuse === null
              ? `✓ solved in ${fmtTime(b)}`
              : `best: ${fmtTime(b)} left`
            : fuse === null
              ? "no clock · coached"
              : `${fmtTime(fuse)} fuse`;
        const picture = pictures[i];
        return h(
          "button",
          { class: "level-card", onclick: () => startLevel(i), onpointerenter: picture?.play, onfocus: picture?.play },
          picture?.el ?? null,
          h("span", { class: "level-code" }, lv.code),
          h("span", { class: "level-title" }, lv.title),
          h("span", { class: "level-attack" }, lv.attack),
          h("span", { class: "level-best" }, line),
        );
      }),
    );
  };
  renderTiers();

  app.replaceChildren(
    h(
      "main",
      { class: "title-screen" },
      h("h1", { class: "logo" }, "EVE IS LISTENING"),
      h("p", { class: "tagline" }, "First learn what keeps her out. Then play Eve."),
      hero(),
      h(
        "p",
        { class: "story" },
        "Four systems protect their secrets with real encryption, and each one uses it wrong. You never get their keys. You won't need them.",
      ),
      h(
        "div",
        { class: "learn-grid" },
        h(
          "button",
          { class: "primer-card-btn", onclick: showLessons },
          h("span", { class: "primer-kicker" }, "NEW TO ENCRYPTION?"),
          h("span", { class: "primer-head" }, "Encryption 101 ▸"),
          h("span", { class: "dim" }, learned ? `${learned} of ${LESSONS.length} lessons done.` : "Six short lessons, from one shared key to HTTPS."),
        ),
        h(
          "button",
          { class: "primer-card-btn", onclick: showPrimer },
          h("span", { class: "primer-kicker" }, "BEFORE LEVELS 1 TO 3"),
          h("span", { class: "primer-head" }, "Briefing room ▸"),
          h("span", { class: "dim" }, "Blocks, XOR and AES modes in two minutes."),
        ),
      ),
      h("h2", { class: "section-head" }, "difficulty"),
      tierRow,
      tierInfo,
      h("h2", { class: "section-head" }, "missions"),
      levelGrid,
      h(
        "div",
        { class: "row center title-foot" },
        soundToggle(),
        h("span", { class: "fineprint" }, "Runs entirely in your browser. No data leaves the page."),
      ),
    ),
  );
}

function showPrimer() {
  teardown();
  teardown = () => {};
  window.scrollTo(0, 0);
  app.replaceChildren(
    primer(() => {
      setTier("recruit");
      startLevel(0);
    }, showTitle),
  );
}

function showLessons() {
  teardown();
  teardown = () => {};
  window.scrollTo(0, 0);
  app.replaceChildren(
    lessons(showTitle, () => {
      setTier("recruit");
      startLevel(LEVELS.findIndex((l) => l.id === "man-in-the-middle"));
    }),
  );
}

function startLevel(index: number) {
  teardown();
  const lv: LevelDef = LEVELS[index];
  const t = tier;
  const fuse = fuseMs(lv, t);
  const timer = new Countdown(fuse === null ? null : fuse / 1000);
  const term = new Terminal();
  const clock = h("div", { class: `clock${fuse === null ? " stopwatch" : ""}`, role: "timer", title: fuse === null ? "training: no time limit" : "" }, fmtTime(fuse ?? 0));
  const workspace = h("div", { class: "workspace" });
  const aside = h("aside", { class: "panel brief" });
  let coach: Coach | null = null;
  let over = false;
  let hintsUsed = 0;
  let lastSecond = -1;

  // One path for every time cost: log it, shake the clock, end the round if it hits zero.
  let shakeTimer = 0;
  function penalize(base: number, why: string) {
    if (over) return;
    sfx.play("bad");
    const seconds = Math.round(base * t.penaltyScale);
    if (!seconds) {
      term.line(`${why}  (training: no time lost)`, "warn");
      return;
    }
    charge(seconds, why);
  }
  function charge(seconds: number, why: string) {
    timer.penalize(seconds);
    term.line(`−${seconds}s  ${why}`, "warn");
    clock.classList.remove("hit");
    void clock.offsetWidth; // restart the shake animation
    clock.classList.add("hit");
    // Drop the shake class afterwards, or it would override the critical blink forever.
    // A timer, not animationend: that event never fires while the tab is hidden.
    clearTimeout(shakeTimer);
    shakeTimer = window.setTimeout(() => clock.classList.remove("hit"), 400);
  }

  const hints = lv.hints(t);
  const hintBox = h("div", { class: "hints" });
  const hintBtn = h("button", { class: "btn ghost small" }, t.hintCost ? `REVEAL HINT (−${t.hintCost}s)` : "SHOW HINT (free)");
  hintBtn.addEventListener("click", () => {
    if (over || hintsUsed >= hints.length || timer.remainingMs <= t.hintCost * 1000) return;
    if (t.hintCost) charge(t.hintCost, `hint ${hintsUsed + 1} revealed`);
    else term.line(`hint ${hintsUsed + 1} revealed`, "dim");
    const p = h("p", { class: "hint" });
    p.innerHTML = `<b>Hint ${hintsUsed + 1}.</b> ${hints[hintsUsed]}`;
    hintBox.append(p);
    hintsUsed++;
    if (hintsUsed >= hints.length) hintBtn.disabled = true;
  });

  const briefing = h("div", { class: "briefing" });
  briefing.innerHTML = lv.briefing(t);

  timer.onTick = (ms) => {
    clock.textContent = fmtTime(ms);
    if (timer.countsUp) return;
    const critical = ms < 30_000;
    clock.classList.toggle("critical", critical);
    const sec = Math.ceil(ms / 1000);
    if (critical && sec !== lastSecond) sfx.play("tick");
    lastSecond = sec;
    // A hint must never be the thing that detonates the device.
    const affordable = ms > t.hintCost * 1000;
    if (hintsUsed < hints.length && hintBtn.disabled === affordable) {
      hintBtn.disabled = !affordable;
      hintBtn.title = affordable ? "" : "not enough time left for a hint";
    }
  };
  timer.onExpire = () => end(false);

  function end(won: boolean, stats: Record<string, string | number> = {}) {
    if (over) return;
    over = true;
    timer.stop();
    const left = timer.remainingMs;
    const took = timer.elapsedMs;
    // The rAF clock pauses in background tabs, so the deadline can pass unnoticed: a "win" at 0 is a loss.
    if (left <= 0) won = false;
    clock.textContent = fmtTime(timer.countsUp ? took : left);
    clock.classList.remove("critical", "hit");
    screen.inert = true; // freeze the board under the overlay (keyboard included)
    coach?.destroy();
    sfx.play(won ? "win" : "lose");
    const score = timer.countsUp ? took : left;
    let record = false;
    if (won) {
      const best = loadBest();
      const key = bestKey(lv, t);
      if (better(t, score, best[key])) {
        best[key] = score;
        record = store.set(BEST_KEY, best); // only claim "new best" if it was actually saved
      }
    }
    const next = LEVELS[index + 1];
    const lesson = h("p", { class: "lesson" });
    lesson.innerHTML = lv.lesson;
    const timeLine = timer.countsUp ? `solved in ${fmtTime(took)}` : `${fmtTime(left)} left on the fuse`;
    const shareText = `I broke ${lv.code} "${lv.title}" (${lv.attack}) in Eve Is Listening on ${t.name}: ${timeLine}, ${hintsUsed} hint${hintsUsed === 1 ? "" : "s"}.`;
    const shareOut = h("input", { class: "text-in share-out", readOnly: true, value: shareText, hidden: true, "aria-label": "result to share" });
    const shareBtn = h("button", { class: "btn ghost small" }, "⧉ COPY RESULT");
    shareBtn.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(shareText);
        shareBtn.textContent = "✓ COPIED";
      } catch {
        // clipboard blocked (sandboxed iframe, http): show it so it can be copied by hand
        shareOut.hidden = false;
        shareOut.select();
      }
    });
    const harder = TIER_ORDER[TIER_ORDER.indexOf(t.id) + 1];
    const overlay = h(
      "div",
      { class: `overlay ${won ? "won" : "lost"}`, role: "dialog", "aria-modal": "true" },
      h(
        "div",
        { class: "overlay-card" },
        h("h2", {}, won ? "DEVICE DISARMED" : "DETONATION"),
        h("p", { class: "overlay-sub" }, won ? `${timeLine}${record ? "  ·  new best" : ""}` : "The connection timed out. Key rotated."),
        won
          ? h(
              "ul",
              { class: "stats" },
              ...Object.entries({ ...stats, "hints used": hintsUsed, difficulty: t.name }).map(([k, v]) => h("li", {}, h("span", {}, k), h("b", {}, String(v)))),
            )
          : null,
        lesson,
        won ? h("div", { class: "row center" }, shareBtn) : null,
        shareOut,
        h(
          "div",
          { class: "row center" },
          h("button", { class: "btn ghost", onclick: showTitle }, "MENU"),
          h("button", { class: "btn", onclick: () => startLevel(index) }, "RETRY"),
          won && next ? h("button", { class: "btn danger", onclick: () => startLevel(index + 1) }, `NEXT: ${next.code}`) : null,
          won && harder
            ? h("button", { class: "btn ghost", onclick: () => (setTier(harder), startLevel(index)) }, `TRY ON ${TIERS[harder].name.toUpperCase()}`)
            : null,
        ),
      ),
    );
    app.append(overlay);
    // Focus the card, not a button: a win triggered by Enter in an input would otherwise
    // deliver the same keypress to RETRY and instantly restart the level.
    const card = overlay.querySelector<HTMLElement>(".overlay-card")!;
    card.tabIndex = -1;
    setTimeout(() => card.focus(), 0);
  }

  const unmount = lv.mount(workspace, {
    term,
    tier: t,
    penalize,
    win: (stats) => end(true, stats),
    coach: (steps: CoachStep[]) => {
      if (!t.coach) return () => {};
      const c = new Coach(steps, workspace);
      coach = c;
      c.refresh();
      return () => c.refresh();
    },
    sound: (name) => sfx.play(name),
  });

  const coachEl = (coach as Coach | null)?.el ?? null;
  aside.append(...(coachEl ? [coachEl] : []), h("header", { class: "panel-title" }, "briefing"), briefing, hintBox, hintBtn);

  const screen = h(
    "div",
    { class: `level-screen tier-${t.id}` },
    h(
      "header",
      { class: "topbar" },
      h("button", { class: "btn ghost small", onclick: showTitle }, "◂ ABORT"),
      h(
        "div",
        { class: "topbar-title" },
        h("span", { class: "level-code" }, lv.code),
        ` ${lv.title}`,
        h("span", { class: "dim" }, `  ·  ${lv.attack}`),
        h("span", { class: `tier-badge tier-${t.id}` }, t.name),
      ),
      clock,
    ),
    h("div", { class: "layout" }, aside, workspace, h("div", { class: "side" }, term.el, lv.noXor ? null : xorCalc())),
  );
  app.replaceChildren(screen);
  window.scrollTo(0, 0);

  term.line(`link established · ${lv.code} · ${fuse === null ? "training mode, no clock" : `fuse ${fmtTime(fuse)}`}`, "dim");
  timer.start();
  teardown = () => {
    timer.stop();
    coach?.destroy();
    unmount?.();
  };
}

showTitle();
