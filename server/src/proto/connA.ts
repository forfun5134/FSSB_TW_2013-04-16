/**
 * Connection-A body builders/parsers — docs/03 §5 + docs/09 §1.
 * Bodies have NO inner header (docs/03 §1).
 */

export const MAGIC_15001 = "A187FC0631150D53"; // 16 ASCII + NUL at @16 (docs/03 §5.1)

export interface Login15001 {
  arg1: number; // u32 @53 (profile+3860)
  argStr: string; // 21B @57 (profile+3864)
  field78: number; // u32 @78
  field82: number; // u32 @82 (profile+3812)
  loginId: string; // 41B @86
  password: string; // 33B @127 (plaintext)
  extra: string; // 37B @160 (profile+1490)
}

function cstr(bytes: Uint8Array, off: number, len: number): string {
  const slice = bytes.subarray(off, off + len);
  const end = slice.indexOf(0);
  // Big5/CP950 on the wire (TW client); ASCII decodes identically.
  return new TextDecoder("big5").decode(end === -1 ? slice : slice.subarray(0, end));
}

/** Parse C2S 15001 (197 B). Throws on bad magic / short body. */
export function parse15001(body: Uint8Array): Login15001 {
  if (body.length < 197) throw new Error(`15001 too short: ${body.length}`);
  const magic = cstr(body, 0, 16);
  if (magic !== MAGIC_15001) throw new Error(`15001 bad magic: ${JSON.stringify(magic)}`);
  const u32 = (off: number) =>
    body[off]! | (body[off + 1]! << 8) | (body[off + 2]! << 16) | (body[off + 3]! << 24);
  return {
    arg1: u32(53) >>> 0,
    argStr: cstr(body, 57, 21),
    field78: u32(78) >>> 0,
    field82: u32(82) >>> 0,
    loginId: cstr(body, 86, 41),
    password: cstr(body, 127, 33),
    extra: cstr(body, 160, 37),
  };
}

/** S2C 1501 — auth result (docs/09 §1): [u32 0][u32 status] = 8 B. */
export function build1501(status: number): Uint8Array {
  const out = new Uint8Array(8);
  writeU32(out, 4, status >>> 0);
  return out;
}

export interface Login1004Options {
  token: string; // ≤20 chars, stored as 21B NUL-padded
  v78?: number; // profile dword@108 — accepted 1..3 (default 1)
  v82?: number; // profile dword@6012 — accepted <4 (default 0)
  v76?: number; // profile+3857 — 1..99 (default 1)
  v79?: number; // profile+3858 — 1..2 (default 1)
  blob37?: Uint8Array; // profile+1527 (default zeros)
  flag?: number; // u8 tail (default 0)
}

/** S2C 1004 success body (docs/09 §1), count=0 → 77 B. */
export function build1004(opts: Login1004Options): Uint8Array {
  const out = new Uint8Array(77);
  // u32 status @0 = 0
  const tok = new TextEncoder().encode(opts.token.slice(0, 20));
  out.set(tok, 4); // 21B field already zero-padded
  writeU32(out, 25, (opts.v78 ?? 1) >>> 0);
  writeU32(out, 29, (opts.v82 ?? 0) >>> 0);
  out[33] = (opts.v76 ?? 1) & 0xff;
  out[34] = (opts.v79 ?? 1) & 0xff;
  writeU32(out, 35, 0); // count N = 0
  if (opts.blob37) out.set(opts.blob37.subarray(0, 37), 39);
  out[76] = (opts.flag ?? 0) & 0xff;
  return out;
}

/** S2C 3408 file-verify with empty list (docs/09 §1): [u32 0][u32 0] → client proceeds. */
export function build3408Empty(): Uint8Array {
  return new Uint8Array(8);
}

/** Random session token (≤20 chars, stage handshake echoes it). */
export function newToken(): string {
  const bytes = new Uint8Array(10);
  crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join(""); // 20 hex chars
}

function writeU32(b: Uint8Array, off: number, v: number): void {
  b[off] = v & 0xff;
  b[off + 1] = (v >>> 8) & 0xff;
  b[off + 2] = (v >>> 16) & 0xff;
  b[off + 3] = (v >>> 24) & 0xff;
}
