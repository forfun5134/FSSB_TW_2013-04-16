/**
 * Minimal Big5/CP950 encoder built by inverting Bun's TextDecoder("big5")
 * (full ICU decode is available; no encoder ships with the runtime and we
 * refuse to add a dependency for one name field).  One-time scan of the
 * 2-byte CP950 space builds the reverse map; ASCII passes through byte-
 * identical to the old TextDecoder path, unmappable characters become '?'
 * (same policy as iconv lossy).  Decode side = TextDecoder("big5") in
 * proto/connA.ts, proto/lobby.ts, proto/char.ts — round-trip guaranteed
 * because the map is derived from that exact decoder.
 */

let reverse: Map<string, readonly [number, number]> | null = null;

function getReverse(): Map<string, readonly [number, number]> {
  if (reverse) return reverse;
  const dec = new TextDecoder("big5");
  const m = new Map<string, readonly [number, number]>();
  for (let lead = 0x81; lead <= 0xfe; lead++) {
    for (let trail = 0x40; trail <= 0xfe; trail++) {
      if (trail === 0x7f) continue;
      const s = dec.decode(Uint8Array.of(lead, trail));
      if (s.length === 1 && s !== "�" && !m.has(s)) m.set(s, [lead, trail]);
    }
  }
  reverse = m;
  return m;
}

/** Encode `s` as Big5 bytes clipped to `len` bytes (NUL-padded). */
export function encodeBig5Fixed(s: string, len: number): Uint8Array {
  const out = new Uint8Array(len);
  const m = getReverse();
  let o = 0;
  for (const ch of s) {
    if (o >= len) break;
    const c = ch.codePointAt(0)!;
    if (c === 0) break;
    if (c <= 0x7f) {
      out[o++] = c;
      continue;
    }
    const pair = m.get(ch);
    if (pair && o + 1 < len) {
      out[o++] = pair[0];
      out[o++] = pair[1];
    } else if (o < len) {
      out[o++] = 0x3f; // '?' — lossy, matches iconv policy
    }
  }
  return out;
}
