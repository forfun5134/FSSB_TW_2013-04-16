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
  /** count-pairs payload @35 (RE 2026-12-17): up to 10 × [u32 key][u32
   *  value] stored by the Login reader (sub_72AF20 → sub_5A3000) into
   *  profile[1887+2·key] as court-ground weights (key 0..9 = ground
   *  p01..p10.png of atlas court_ground_ad; receiving key 9 triggers
   *  normalization to a 100 % total). Default = equal 10 each (sum 100,
   *  DERIVED [I] — official values are server config, absent from all
   *  assets); the 30 s court timer (CGControlSys::sub_59EC80 →
   *  sub_5A30B0) then re-picks a weighted-random ground. */
  courtWeights?: number[];
}

/**
 * S2C 1004 success body — LOGIN-time variant (docs/09 §1), read by the
 * Login layer `sub_72AF20`:
 *   `[u32 0][21B token][u32 v78][u32 v82][u8 v76][u8 v79]
 *    [u32 count][count×(u32 key, u32 value)][37B blob][u8 flag]`
 * → 77 + 8·count bytes (77 B with count=0).
 */
export function build1004(opts: Login1004Options): Uint8Array {
  const weights = opts.courtWeights ?? [10, 10, 10, 10, 10, 10, 10, 10, 10, 10];
  const n = Math.min(weights.length, 10); // sub_5A3000 rejects key ≥ 10
  const out = new Uint8Array(77 + 8 * n);
  // u32 status @0 = 0
  const tok = new TextEncoder().encode(opts.token.slice(0, 20));
  out.set(tok, 4); // 21B field already zero-padded
  writeU32(out, 25, (opts.v78 ?? 1) >>> 0);
  writeU32(out, 29, (opts.v82 ?? 0) >>> 0);
  out[33] = (opts.v76 ?? 1) & 0xff;
  out[34] = (opts.v79 ?? 1) & 0xff;
  writeU32(out, 35, n); // count N (court-ground weight pairs)
  let o = 39;
  for (let k = 0; k < n; k++) {
    writeU32(out, o, k); // key = ground index 0..9
    writeU32(out, o + 4, (weights[k] ?? 0) >>> 0); // weight (≤100 total preferred)
    o += 8;
  }
  if (opts.blob37) out.set(opts.blob37.subarray(0, 37), o);
  out[o + 37] = (opts.flag ?? 0) & 0xff;
  return out;
}

/**
 * S2C 1004 — STAGE-entry variant (20 B), read by VSLobby `sub_AA1550`,
 * Channel `sub_620DF0` and Lobby `sub_707910` (all dispatch on status0):
 *   `[u32 0][u32 v44@4][u32 flag@8][u32 entryType@12][u32 mode@16]`
 *   · @4 → Lobby case0 byte5712 = (==1) branch [V]
 *   · @8 → VSLobby/Channel profile byte5712 = (==1) [V]
 *   · @12 → profile dword4736 (entry type; 0 = normal → UI layer 2,
 *     2/3/4 = special-entry branches) [I]
 *   · @16 → profile byte5713 + mode via sub_5A79D0 (0 = normal mode0,
 *     nonzero = mode2 "special account") [I]
 * The Login-layer full body must NOT be reused here: its token bytes
 * make @16 nonzero → byte5713=1 → every normal account ran in profile
 * mode2 (bug fixed 2026-12-17). No token is read at stage time — the
 * handshake already carried it in C2S 1003.
 */
export function build1004StageEntry(): Uint8Array {
  const out = new Uint8Array(20);
  // status@0 = 0 (Logic entry-ack: 0 = ok)
  writeU32(out, 4, 1); // @4 Lobby byte5712 branch [V]
  writeU32(out, 8, 1); // @8 VSLobby/Channel byte5712 [V]
  writeU32(out, 12, 0); // @12 dword4736 = normal entry [I]
  writeU32(out, 16, 0); // @16 byte5713=0 → profile mode0 [I]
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
