import { CipherDiagram } from "../ui/diagram";
import { charOf, h, hexByte } from "../ui/dom";
import { HexView } from "../ui/hexview";
import { OracleNotebook, confirmHits } from "./oracle-math";
import type { PredByte } from "./predict";
import { PaddingOracleServer } from "./servers";
import type { LevelContext } from "./types";

export function mountOracle(root: HTMLElement, ctx: LevelContext) {
  const { tier } = ctx;
  // Elite hides the code length (4–6 digits): the padding you uncover at byte f reveals it.
  const digits = tier.publicFormat ? 4 : 4 + Math.floor(Math.random() * 3);
  const server = new PaddingOracleServer(undefined, undefined, { digits, lengthPublic: tier.publicFormat });
  const iv = server.token.slice(0, 16);
  const c1 = server.token.slice(16);
  const oracle = (a: Uint8Array, b: Uint8Array) => server.oracle(a, b);
  const nb = new OracleNotebook(iv);
  const useNotebook = tier.coach; // Recruit: the arithmetic is done and explained for you
  /** What the diagram says about the last request: a single probe of the current IV′, or a whole sweep. */
  let status: { ok: boolean; text: string } | null = null;

  const intercepted = new HexView(server.token, { label: (i) => (i === 0 ? "IV" : "C1") });
  const attackIv = new HexView(new Uint8Array(16), {
    label: () => "IV′",
    editable: true,
    onChange: () => {
      status = null;
      draw();
    },
  });
  const queries = h("span", { class: "counter" }, "0");
  const pos = h(
    "select",
    { class: "sel", "aria-label": "byte position" },
    // Hex labels, matching the grid's column headers and the hints ("sweep byte f").
    ...Array.from({ length: 16 }, (_, i) => h("option", { value: String(i) }, `byte ${i.toString(16)}`)),
  );
  pos.value = "15";
  const ix = (i: number) => i.toString(16);
  const progress = h("progress", { max: 256, value: 0, class: "sweep-bar" });
  const hits = h("div", { class: "chips" });
  const code = h("input", {
    class: "text-in code-in",
    placeholder: tier.publicFormat ? "####" : "code",
    maxLength: tier.publicFormat ? 4 : 8,
    inputMode: "numeric",
    autocomplete: "off",
    "aria-label": "disarm code",
  });
  const sweepBtn = h("button", { class: "btn", onclick: sweep }, "SWEEP 00..FF");
  const disarmBtn = h("button", { class: "btn danger", onclick: disarm }, "DISARM");
  const aimBtn = h("button", { class: "btn ghost", onclick: aim }, "AIM");
  const diagram = new CipherDiagram(
    "cbc",
    "The device computes P′ = AES⁻¹(C1) ⊕ IV′ and checks only that P′ ends in valid padding (01, or 02 02, or 03 03 03 …). You choose IV′, so you choose what gets XORed in.",
  );
  const noteD = h("div", { class: "nb-row" });
  const noteP = h("div", { class: "nb-row" });
  const noteCode = h("p", { class: "nb-code" });
  const notebook = h(
    "section",
    { class: "panel" },
    h("header", { class: "panel-title" }, "notebook · what you've learned"),
    h("p", { class: "dim" }, "D = AES⁻¹(C1), the hidden value before the XOR. Once you know D[j], the real plaintext is P[j] = D[j] ⊕ IV[j]."),
    noteD,
    noteP,
    noteCode,
    h("div", { class: "row" }, aimBtn),
  );
  let sweeping = false;

  const bump = () => (queries.textContent = String(server.queries));

  function draw() {
    const cur = attackIv.bytes;
    const pt: PredByte[] = cur.length
      ? Array.from(cur, (v, j) => {
          const d = useNotebook ? nb.d[j] : null;
          return d === null ? { v: null, s: "unknown" as const } : { v: d ^ v, s: "same" as const };
        })
      : [];
    diagram.update(
      [
        {
          ctLabel: "C1 (intercepted)",
          ct: c1,
          ptLabel: "P′",
          pt,
          tone: status ? (status.ok ? "win" : "bad") : "dim",
          note: status?.text ?? "",
        },
      ],
      { label: "IV′ (yours)", bytes: cur, changed: Array.from(cur, (v) => v !== 0), note: "only XORed into P′" },
    );
    if (useNotebook) renderNotebook();
  }

  function renderNotebook() {
    const cellsOf = (f: (j: number) => string, cls: (j: number) => string) =>
      Array.from({ length: 16 }, (_, j) => h("span", { class: `nb-cell ${cls(j)}` }, f(j)));
    noteD.replaceChildren(
      h("span", { class: "hex-label" }, "D"),
      ...cellsOf(
        (j) => (nb.d[j] === null ? "··" : hexByte(nb.d[j]!)),
        (j) => (nb.d[j] === null ? "" : "known"),
      ),
    );
    noteP.replaceChildren(
      h("span", { class: "hex-label" }, "P"),
      ...cellsOf(
        (j) => (nb.d[j] === null ? "·" : nb.plain(j)! < 0x20 ? hexByte(nb.plain(j)!) : charOf(nb.plain(j)!)),
        (j) => (nb.d[j] === null ? "" : j >= 7 && j < 7 + digits ? "known code" : "known"),
      ),
    );
    const got = Array.from({ length: digits }, (_, k) => (nb.d[7 + k] === null ? "_" : charOf(nb.plain(7 + k)!)));
    noteCode.innerHTML = `code (bytes 7–${ix(6 + digits)}): <b>${got.join(" ")}</b>`;
    const t = nb.nextTarget();
    aimBtn.disabled = t === null || t < 7 || nb.d[15] === null;
    aimBtn.textContent = t !== null && t >= 7 && nb.d[15] !== null ? `AIM AT BYTE ${ix(t)} (tail → ${hexByte(16 - t)})` : "AIM";
  }

  function aim() {
    const t = nb.nextTarget();
    if (t === null) return;
    attackIv.set(nb.aim(t));
    pos.value = String(t);
    status = null;
    ctx.term.line(`IV′ tail set so bytes ${ix(t + 1)}–f decrypt to ${hexByte(16 - t)}; now sweep byte ${ix(t)}`, "dim");
    draw();
  }

  function probe() {
    const ok = server.oracle(attackIv.bytes, c1);
    status = { ok, text: ok ? "padding valid ✓" : "padding error ✗" };
    bump();
    diagram.pulse();
    ctx.term.line(`POST /config  IV′‖C1`, "cmd");
    ctx.term.line(ok ? "← 403 INVALID_CONFIG   (padding OK)" : "← 500 PADDING_ERROR", ok ? "warn" : "err");
    draw();
  }

  function sweep() {
    if (sweeping) return;
    sweeping = true;
    sweepBtn.disabled = true;
    const i = Number(pos.value);
    const base = attackIv.bytes;
    const found: number[] = [];
    let v = 0;
    hits.replaceChildren(); // old hits belong to an old position: don't leave them clickable
    progress.value = 0;
    ctx.term.line(`sweeping IV′[${ix(i)}] over 00..ff`, "cmd");
    if (tier.sweepCost) ctx.penalize(tier.sweepCost, "256 queries tripped the rate limiter");
    diagram.pulse();
    const step = () => {
      for (let k = 0; k < 16 && v < 256; k++, v++) {
        const trial = base.slice();
        trial[i] = v;
        if (server.oracle(trial, c1)) found.push(v);
      }
      progress.value = v;
      bump();
      if (v < 256) return void setTimeout(step, 12); // timers, not rAF: keeps going in a background tab
      sweeping = false;
      sweepBtn.disabled = false;
      finish(i, base, found);
    };
    step();
  }

  function finish(i: number, base: Uint8Array, found: number[]) {
    status = { ok: found.length > 0, text: `sweep ${ix(i)}: ${found.length} hit${found.length === 1 ? "" : "s"}` };
    ctx.term.line(
      found.length ? `valid padding when IV′[${ix(i)}] ∈ {${found.map((f) => "0x" + hexByte(f)).join(", ")}}` : "no value gave valid padding: check your tail bytes",
      found.length ? "ok" : "err",
    );
    ctx.sound(found.length ? "ok" : "bad");

    if (useNotebook) {
      if (!nb.tailReady(i, base)) {
        ctx.term.line(`the bytes right of ${ix(i)} weren't set up for padding ${hexByte(16 - i)}, so this sweep can't be decoded. Press AIM first.`, "warn");
      } else {
        const real = confirmHits(oracle, base, c1, i, found);
        bump();
        if (found.length > 1 && real.length === 1) {
          ctx.term.line(`re-checked ${found.length} hits by disturbing byte ${ix(i - 1)}: only 0x${hexByte(real[0])} is real`, "dim");
        }
        if (real.length === 1) {
          const r = nb.record(i, real[0]);
          const pad = 16 - i;
          ctx.term.line(`IV′[${ix(i)}] ⊕ D[${ix(i)}] = ${hexByte(pad)}  ⇒  D[${ix(i)}] = ${hexByte(real[0])} ⊕ ${hexByte(pad)} = ${hexByte(r.d)}`, "info");
          ctx.term.line(`P[${ix(i)}] = D ⊕ IV[${ix(i)}] = ${hexByte(r.d)} ⊕ ${hexByte(iv[i])} = ${hexByte(r.p)}${r.p >= 0x20 && r.p < 0x7f ? `  '${charOf(r.p)}'` : ""}`, "ok");
          if (r.freebies.length) {
            ctx.term.line(`P[f] = ${hexByte(r.p)} means ${r.p} bytes of padding: D[${ix(r.freebies[0])}..e] are known for free`, "ok");
          }
        }
      }
    }

    if (tier.hitChips) {
      hits.replaceChildren(
        ...found.map((f) =>
          h(
            "button",
            {
              class: "chip",
              title: `set IV′[${ix(i)}] = 0x${hexByte(f)}`,
              onclick: () => {
                const b = attackIv.bytes;
                b[i] = f;
                attackIv.set(b, true);
                draw();
              },
            },
            `IV′[${ix(i)}] = 0x${hexByte(f)}`,
          ),
        ),
      );
    }
    draw();
    refreshCoach();
  }

  function disarm() {
    const v = server.submitCode(code.value);
    ctx.term.line(`POST /disarm code=${code.value}`, "cmd");
    ctx.term.line(v.status, v.ok ? "ok" : "err");
    if (v.ok) ctx.win({ "oracle queries": server.queries });
    else if (v.status.startsWith("401")) ctx.penalize(30, "wrong code, failsafe timer accelerated");
  }

  code.addEventListener("keydown", (e) => e.key === "Enter" && disarm());

  const codeKnown = () => Array.from({ length: digits }, (_, k) => nb.d[7 + k] !== null).every(Boolean);
  const refreshCoach = ctx.coach([
    {
      text: "The device decrypts whatever you send (IV′ ‖ C1) and only tells you one thing: <b>was the padding valid?</b> Valid padding ends in <code>01</code>, or <code>02 02</code>, or <code>03 03 03</code>… Start with byte f: <b>SWEEP</b> tries all 256 values there.",
      target: () => sweepBtn,
      done: () => nb.d[15] !== null,
    },
    {
      text: "A hit! The device only accepted it because the last byte came out as <code>01</code>. So <b>IV′[f] ⊕ D[f] = 01</b>, which gives us D[f], and then the real last byte <b>P[f] = D[f] ⊕ IV[f] = 05</b>. Padding of 05 means the last five bytes are all 05, so the notebook gets bytes b–f for free. The 4-digit code is bytes 7–a.",
      target: () => notebook,
      ack: true,
      done: () => nb.d[10] !== null,
    },
    {
      text: "To read byte a, make bytes b–f decrypt to <code>06</code> so a valid padding needs byte a = <code>06</code> too. <b>AIM</b> sets that up, then <b>SWEEP</b>. Repeat AIM → SWEEP until all four digits are in the notebook.",
      target: () => {
        const t = nb.nextTarget();
        return t !== null && nb.tailReady(t, attackIv.bytes) && pos.value === String(t) ? sweepBtn : aimBtn;
      },
      done: codeKnown,
    },
    {
      text: "The notebook shows the whole code, read one valid-or-not answer at a time. Type it in and <b>DISARM</b>.",
      target: () => (code.value.length === digits ? disarmBtn : code),
    },
  ]);

  draw();

  const bench = h(
    "section",
    { class: "panel" },
    h("header", { class: "panel-title" }, "oracle bench  ·  queries: ", queries),
    h("p", { class: "dim" }, "You send IV′ ‖ C1. The device decrypts it and tells you only whether the padding was valid."),
    attackIv.el,
    h(
      "div",
      { class: "row" },
      pos,
      sweepBtn,
      h("button", { class: "btn ghost", onclick: probe }, "PROBE ONCE"),
      h("button", { class: "btn ghost", onclick: () => (attackIv.set(new Uint8Array(16)), (status = null), draw()) }, "ZERO IV′"),
    ),
    progress,
    hits,
    diagram.el,
  );
  const sections: HTMLElement[] = [
    h(
      "section",
      { class: "panel" },
      h("header", { class: "panel-title" }, "intercepted config  ·  IV ‖ C1"),
      intercepted.el,
      tier.publicFormat ? null : h("p", { class: "dim" }, "Elite: the code is 4 to 6 digits. The padding you uncover tells you which."),
    ),
    bench,
    ...(useNotebook ? [notebook] : []),
    h(
      "section",
      { class: "panel" },
      h("header", { class: "panel-title" }, "disarm"),
      h("div", { class: "row" }, code, disarmBtn),
    ),
  ];
  root.append(...sections);
}
