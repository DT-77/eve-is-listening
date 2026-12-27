// Byte helpers shared by the crypto engine and the UI.

export function randomBytes(n: number): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(n));
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function xor(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length !== b.length) throw new Error(`xor length mismatch: ${a.length} vs ${b.length}`);
  return a.map((v, i) => v ^ b[i]);
}

export function toHex(b: Uint8Array): string {
  return Array.from(b, (v) => v.toString(16).padStart(2, "0")).join("");
}

export function fromHex(hex: string): Uint8Array {
  const clean = hex.replace(/\s+/g, "");
  if (clean.length % 2 !== 0 || /[^0-9a-f]/i.test(clean)) throw new Error("invalid hex");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(clean.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** One char per byte (latin1), so binary garbage keeps its length. */
export function bytesToLatin1(b: Uint8Array): string {
  return Array.from(b, (v) => String.fromCharCode(v)).join("");
}

export function latin1ToBytes(s: string): Uint8Array {
  return Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff);
}

/** Printable view of bytes for the terminal: non-printables become a middle dot. */
export function printable(b: Uint8Array): string {
  return Array.from(b, (v) => (v >= 0x20 && v < 0x7f ? String.fromCharCode(v) : "·")).join("");
}

/** Parse player input where \xNN inserts a raw byte, e.g. "admin\x0b\x0b". */
export function parseEscapes(s: string): Uint8Array {
  const out: number[] = [];
  for (let i = 0; i < s.length; i++) {
    const m = /^\\x([0-9a-fA-F]{2})/.exec(s.slice(i));
    if (m) {
      out.push(parseInt(m[1], 16));
      i += 3;
    } else {
      out.push(s.charCodeAt(i) & 0xff);
    }
  }
  return Uint8Array.from(out);
}
